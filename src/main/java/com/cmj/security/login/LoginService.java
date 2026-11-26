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

    public record VerifyRequest(String loginId, String password, String loginType, String mfaCode, String clientIp) {}
    public record LoginResult(String userId, String userType, String sid) {}
    public record UserStatus(String userId, String userType) {}

    public LoginResult verify(VerifyRequest req) {
        // 1) 사용자 찾기
        UserAccount user = ("TIN".equals(req.loginType()) ? users.findByTin(req.loginId()) : users.findByLoginId(req.loginId()))
            .orElseThrow(() -> new LoginFailedException("invalid_credentials", BAD_CREDENTIALS));

        try {
            // 2) 상태·잠금
            if (!"ACTIVE".equals(user.status())) {
                throw new LoginFailedException("account_disabled", "사용할 수 없는 계정입니다.");
            }
            state.findFailState(user.userId()).filter(LoginStateRepository.FailState::isLocked).ifPresent(s -> {
                throw new LoginFailedException("account_locked", "로그인 실패가 많아 잠긴 계정입니다.",
                    Map.of("unlockAtMillis", s.lockedUntil().toEpochMilli()));
            });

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
        } catch (LoginFailedException e) {
            if (!e.code().startsWith("mfa_required") && !e.code().equals("mfa_resend_too_soon")) {
                state.saveHistory(user.userId(), req.loginId(), "FAIL", e.code(), req.clientIp());
            }
            throw e;
        }

        // 6) 성공
        state.resetFailCount(user.userId());
        state.saveHistory(user.userId(), req.loginId(), "SUCCESS", null, req.clientIp());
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
        state.findFailState(userId).filter(LoginStateRepository.FailState::isLocked).ifPresent(s -> {
            throw new LoginFailedException("account_locked", "잠긴 계정입니다.",
                Map.of("unlockAtMillis", s.lockedUntil().toEpochMilli()));
        });
        checkHrStatus(user);
        return new UserStatus(user.userId(), user.userType());
    }

    /** 실패 횟수 +1 → 허용 횟수(정책 라벨) 이상이면 잠금, 아니면 남은 횟수 안내 */
    private LoginFailedException onBadPassword(UserAccount user) {
        int max = policy.getInt(LOGIN_MAX_FAIL, 5);
        int count = state.increaseFailCount(user.userId());
        if (count >= max) {
            Instant unlockAt = Instant.now().plus(Duration.ofMinutes(policy.getInt(LOGIN_LOCK_MINUTES, 30)));
            state.lock(user.userId(), unlockAt);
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
