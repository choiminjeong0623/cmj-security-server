package com.cmj.security.login;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import com.cmj.security.policy.PolicyLabelService;
import com.cmj.security.repo.LoginStateRepository;
import com.cmj.security.repo.UserAccount;
import com.cmj.security.repo.UserRepository;
import com.cmj.security.session.LoginSessionService;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static com.cmj.security.policy.PolicyLabelService.LOGIN_LOCK_MINUTES;
import static com.cmj.security.policy.PolicyLabelService.LOGIN_MAX_FAIL;

/**
 * 시큐리티 서버의 로그인 규칙. 검사 순서가 곧 정책이다.
 *
 *  1) 사용자 찾기 (ID 또는 TIN)          — 없는 아이디도 "아이디 또는 비밀번호" 오류로 (✅ 무엇이 틀렸는지 구분해 알려주지 않음)
 *  2) 계정 상태·잠금                      — 잠겼으면 해제까지 남은 시간을 알려 줌 (✅ Q18)
 *  3) 비밀번호: STAFF는 AD, 그 외 BCrypt  — 틀리면 남은 시도 횟수를 알려 줌, 허용 횟수는 정책 라벨 (✅)
 *  4) 인사 상태: 휴직·정직·퇴직 차단      — ✅ 비밀번호가 맞은 "뒤에만" 확인·안내 (아이디만으로 인사 상태가 새지 않게)
 *  5) MFA (MFA_YN = 'Y'인 사용자)         — ✅ 관리자·납세자·기관 사용자 모두 적용 가능
 *  6) 성공: 실패 횟수 초기화, 로그인 이력, Redis 세션 생성(setSession) → sid 반환
 */
@Service
public class LoginService {

    private static final Set<String> BLOCKED_HR_STATUS = Set.of("RETIRED", "ON_LEAVE", "SUSPENDED");
    private static final String BAD_CREDENTIALS = "아이디 또는 비밀번호가 올바르지 않습니다.";

    private final UserRepository users;
    private final LoginStateRepository state;
    private final AdAuthenticator ad;
    private final PasswordEncoder passwordEncoder;
    private final MfaService mfa;
    private final PolicyLabelService policy;
    private final LoginSessionService sessions;

    public LoginService(UserRepository users, LoginStateRepository state, AdAuthenticator ad,
                        PasswordEncoder passwordEncoder, MfaService mfa, PolicyLabelService policy,
                        LoginSessionService sessions) {
        this.users = users;
        this.state = state;
        this.ad = ad;
        this.passwordEncoder = passwordEncoder;
        this.mfa = mfa;
        this.policy = policy;
        this.sessions = sessions;
    }

    public record VerifyRequest(String loginId, String password, String loginType, String mfaCode, String clientIp, String userAgent) {}
    public record LoginResult(String userId, String userType, String sid) {}
    public record UserStatus(String userId, String userType) {}

    public LoginResult verify(VerifyRequest req) {
        // 1) 사용자 찾기
        UserAccount user = ("TIN".equals(req.loginType()) ? users.findByTin(req.loginId()) : users.findByLoginId(req.loginId()))
            .orElseThrow(() -> new LoginFailedException("invalid_credentials", BAD_CREDENTIALS));

        // 2) 상태·잠금
        if (!"ACTIVE".equals(user.status())) {
            throw new LoginFailedException("account_disabled", "사용할 수 없는 계정입니다.");
        }
        checkLock(user.userId());

        // 3) 비밀번호
        boolean passwordOk = "STAFF".equals(user.userType())
            ? ad.authenticate(user.loginId(), req.password())
            : user.passwordHash() != null && passwordEncoder.matches(req.password(), user.passwordHash());
        if (!passwordOk) {
            throw onBadPassword(user);
        }

        // 4) 인사 상태 — 비밀번호가 맞은 뒤에만
        checkHrStatus(user);

        // 5) MFA
        if (mfa.isRequired(user)) {
            if (req.mfaCode() == null || req.mfaCode().isBlank()) {
                mfa.requestCode(user);       // 항상 mfa_required 또는 mfa_resend_too_soon 예외
            }
            mfa.verify(user, req.mfaCode()); // 틀리면 mfa_invalid / mfa_expired / account_locked
        }
        // ✅ 실패하면 위에서 예외로 끝남 — 이력은 남기지 않고 실패 횟수만 사용자 계정 컬럼에 (onBadPassword / MFA)
        // 📘 개선안: 실패도 시간·IP·이유와 함께 남기고 같은 IP 반복 실패 알림

        // 6) 성공
        state.resetFailCount(user.userId());
        state.saveSuccessHistory(user.userId(), req.loginId(), req.clientIp(), req.userAgent()); // ✅ 성공 이력만
        String sid = sessions.start(user.userId());   // Redis 세션 생성 = 이전 세션 덮어씀(나중 로그인이 이김)
        return new LoginResult(user.userId(), user.userType(), sid);
    }

    /** 토큰 재발급 때 다시 확인: 그사이 막혔거나 퇴직·휴직·정직이면 재발급 거부 */
    public UserStatus currentStatus(String userId) {
        UserAccount user = users.findById(userId)
            .orElseThrow(() -> new LoginFailedException("account_disabled", "사용할 수 없는 계정입니다."));
        if (!"ACTIVE".equals(user.status())) {
            throw new LoginFailedException("account_disabled", "사용할 수 없는 계정입니다.");
        }
        checkLock(userId);
        checkHrStatus(user);
        return new UserStatus(user.userId(), user.userType());
    }

    /**
     * 잠금 확인 (✅ 2026-11-26)
     *  - 실패 횟수 >= 허용 횟수(LOGIN_MAX_FAIL) 이고 지금 < 마지막 실패 시각 + 잠금 시간(LOGIN_LOCK_MINUTES, 30분) → 잠김
     *    → 해제 시각을 계산해 화면에 "해제까지 남은 시간" 안내 (✅ Q18)
     *  - 허용 횟수는 넘었지만 30분이 지났으면 → 자동 해제: UPDATE로 실패 횟수 0, 이어서 정상 진행
     *  - 30분은 라벨로 관리해 관리자가 화면에서 변경 (✅)
     */
    private void checkLock(String userId) {
        int max = policy.getInt(LOGIN_MAX_FAIL, 5);
        int minutes = policy.getInt(LOGIN_LOCK_MINUTES, 30);
        state.findFailState(userId).ifPresent(s -> {
            s.lockedUntil(max, minutes).ifPresent(until -> {
                throw new LoginFailedException("account_locked", "로그인 실패가 많아 잠긴 계정입니다.",
                    Map.of("unlockAtMillis", until.toEpochMilli()));
            });
            if (s.lockExpired(max, minutes)) {
                state.resetFailCount(userId);
            }
        });
    }

    /** ✅ 실패한 순간 실패 횟수 +1·실패 시각 저장 → 허용 횟수(정책 라벨) 이상이면 잠김 안내, 아니면 남은 횟수 안내 */
    private LoginFailedException onBadPassword(UserAccount user) {
        int max = policy.getInt(LOGIN_MAX_FAIL, 5);
        int count = state.increaseFailCount(user.userId());
        if (count >= max) {
            // 잠금 시각을 따로 저장하지 않음 — 방금 저장한 실패 시각 + 잠금 시간(라벨)이 곧 해제 시각 (✅ 2026-11-26)
            Instant unlockAt = Instant.now().plus(Duration.ofMinutes(policy.getInt(LOGIN_LOCK_MINUTES, 30)));
            return new LoginFailedException("account_locked", "로그인 실패가 많아 계정이 잠겼습니다.",
                Map.of("unlockAtMillis", unlockAt.toEpochMilli()));
        }
        return new LoginFailedException("invalid_credentials", BAD_CREDENTIALS,
            Map.of("remainingAttempts", max - count));
    }

    /** ✅ 인사 DB의 인사 상태로 휴직자·정직자 로그인 차단 (운영 중 추가한 대표 규칙) */
    private void checkHrStatus(UserAccount user) {
        if (!"STAFF".equals(user.userType())) return;
        state.findHrStatus(user.employeeNo()).filter(BLOCKED_HR_STATUS::contains).ifPresent(s -> {
            throw new LoginFailedException("hr_status_blocked", "인사 상태로 인해 로그인할 수 없습니다.",
                Map.of("hrStatus", s));
        });
    }
}
