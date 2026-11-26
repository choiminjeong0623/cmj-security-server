package com.cmj.security.login;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import com.cmj.security.policy.PolicyLabelService;
import com.cmj.security.repo.LoginStateRepository;
import com.cmj.security.repo.MfaRepository;
import com.cmj.security.repo.UserAccount;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static com.cmj.security.policy.PolicyLabelService.*;

/**
 * MFA 인증번호 발송·검증 (✅ 직접 개발, 2026-11-26 확인)
 *
 *  발송: 6자리 생성 → 해시 + 전송 시각을 DB에 저장 → SMS·이메일 발송
 *        ✅ 유효 시간 10분, 그동안은 재전송 불가 (전송 로직 중간에 전송 시각 확인)
 *        ✅ 이유: 문자 폭탄·발송 비용 낭비 방지
 *  검증: 전송 시각 + 10분 안인지 → 해시 비교 → 틀리면 횟수 +1
 *        ✅ 허용 횟수를 넘으면 비밀번호처럼 로그인을 막음, 허용 횟수는 라벨로 관리(관리자 변경)
 *
 * ✅ 적용 대상: 관리자·납세자·기관 사용자 전부 — 사용자별 MFA_YN(Y/N)으로 켜고 끔
 */
@Service
public class MfaService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final MfaRepository mfaCodes;
    private final LoginStateRepository loginState;
    private final PasswordEncoder hasher;
    private final PolicyLabelService policy;
    private final MfaNotifier notifier;

    public MfaService(MfaRepository mfaCodes, LoginStateRepository loginState, PasswordEncoder hasher,
                      PolicyLabelService policy, MfaNotifier notifier) {
        this.mfaCodes = mfaCodes;
        this.loginState = loginState;
        this.hasher = hasher;
        this.policy = policy;
        this.notifier = notifier;
    }

    public boolean isRequired(UserAccount user) {
        return "Y".equals(user.mfaYn());
    }

    /**
     * 아이디·비밀번호가 맞은 뒤, 인증번호 없이 들어온 요청 = 발송(또는 재발송) 요청.
     * 결과는 항상 예외(mfa_required / mfa_resend_too_soon) → 화면은 둘 다 "인증번호 입력란"을 보여 준다.
     */
    public void requestCode(UserAccount user) {
        Duration valid = Duration.ofMinutes(policy.getInt(MFA_VALID_MINUTES, 10));
        mfaCodes.find(user.userId())
            .map(c -> c.sentAt().plus(valid))
            .filter(until -> until.isAfter(Instant.now()))
            .ifPresent(until -> {   // 10분 안 → 재전송 불가
                long retryAfter = Duration.between(Instant.now(), until).toSeconds();
                throw new LoginFailedException("mfa_resend_too_soon", "아직 인증번호를 다시 보낼 수 없습니다.",
                    Map.of("retryAfterSeconds", retryAfter));
            });

        String code = String.format("%06d", RANDOM.nextInt(1_000_000));
        mfaCodes.save(user.userId(), hasher.encode(code));   // 원문은 저장하지 않음 (해시)
        notifier.send(user, code);
        throw new LoginFailedException("mfa_required", "인증번호를 입력하세요.",
            Map.of("expiresInSeconds", valid.toSeconds()));
    }

    /** 통과하면 그냥 돌아가고, 아니면 이유와 함께 예외 */
    public void verify(UserAccount user, String code) {
        Duration valid = Duration.ofMinutes(policy.getInt(MFA_VALID_MINUTES, 10));
        MfaRepository.MfaCode saved = mfaCodes.find(user.userId())
            .orElseThrow(() -> new LoginFailedException("mfa_expired", "인증번호가 만료되었습니다. 다시 받아 주세요."));

        if (saved.sentAt().plus(valid).isBefore(Instant.now())) {
            mfaCodes.delete(user.userId());
            throw new LoginFailedException("mfa_expired", "인증번호가 만료되었습니다. 다시 받아 주세요.");
        }
        if (hasher.matches(code, saved.codeHash())) {
            mfaCodes.delete(user.userId());   // 한 번만 쓰게
            return;
        }

        int max = policy.getInt(MFA_MAX_FAIL, 5);
        int failed = mfaCodes.increaseFailCount(user.userId());
        if (failed >= max) {                 // ✅ 비밀번호처럼 로그인을 막음 (무차별 대입 방지)
            mfaCodes.delete(user.userId());
            // ⚠️ 예시: 비밀번호 실패와 같은 컬럼(실패 횟수·실패 시각)으로 잠금 → 30분(라벨) 뒤 자동 해제
            loginState.markLockedNow(user.userId(), policy.getInt(LOGIN_MAX_FAIL, 5));
            Instant unlockAt = Instant.now().plus(Duration.ofMinutes(policy.getInt(LOGIN_LOCK_MINUTES, 30)));
            throw new LoginFailedException("account_locked", "인증번호를 여러 번 틀려 계정이 잠겼습니다.",
                Map.of("unlockAtMillis", unlockAt.toEpochMilli()));
        }
        throw new LoginFailedException("mfa_invalid", "인증번호가 올바르지 않습니다.",
            Map.of("remainingAttempts", max - failed));
    }

    /** SMS·이메일 발송 연동 지점 */
    public interface MfaNotifier {
        void send(UserAccount user, String code);
    }
}
