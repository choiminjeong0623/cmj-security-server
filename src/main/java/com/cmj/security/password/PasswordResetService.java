package com.cmj.security.password;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.cmj.security.login.LoginFailedException;
import com.cmj.security.login.MfaService;
import com.cmj.security.policy.PolicyLabelService;
import com.cmj.security.repo.UserAccount;
import com.cmj.security.repo.UserRepository;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;

import static com.cmj.security.policy.PolicyLabelService.*;

/**
 * 비밀번호 재설정 (비밀번호를 잊었을 때, 로그인 전) — ✅ 직접 개발 (2026-11-26 확인)
 *
 * ✅ 시큐리티 서버에 작성한 이유: 포털 앱은 로그인한 사용자만 들어갈 수 있으므로, 로그인 전 기능은 시큐리티 서버에 둠
 * ✅ 흐름: 이메일/문자 중 선택 → 입력한 사용자 정보(아이디·이메일·TIN·휴대전화번호·생년월일)가 일치하는지 확인
 *         → 인증 → 비밀번호 변경
 *
 * 📘 개선안·일반 원리 (실제로 이렇게 했는지 미확인):
 *  - 정보가 일치하지 않아도 같은 응답 → 계정이 있는지 없는지 드러나지 않게 (계정 열거 방지)
 *  - 인증번호는 MFA처럼 해시 저장·유효 시간·틀린 횟수 제한 (MFA와 같은 정책 라벨 재사용)
 *  - 인증을 통과하면 짧게 유효한 재설정 토큰을 발급 → 마지막 단계는 그 토큰으로만 가능
 */
@Service
public class PasswordResetService {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration TOKEN_TTL = Duration.ofMinutes(10); // ⚠️ 예시 값

    private final UserRepository users;
    private final PasswordResetRepository resets;
    private final PasswordRules rules;
    private final PolicyLabelService policy;
    private final MfaService.MfaNotifier notifier; // MFA와 같은 SMS·이메일 발송 연동 재사용

    public PasswordResetService(UserRepository users, PasswordResetRepository resets, PasswordRules rules,
                                PolicyLabelService policy, MfaService.MfaNotifier notifier) {
        this.users = users;
        this.resets = resets;
        this.rules = rules;
        this.policy = policy;
        this.notifier = notifier;
    }

    public record ResetRequest(String loginId, String email, String tin, String mobile, String birthDate,
                               String channel) {}

    /** 1단계: 본인 정보 확인 + 인증번호 발송. 일치하지 않아도 같은 응답 (📘) */
    @Transactional
    public void request(ResetRequest req) {
        Optional<UserAccount> user = users.findForReset(req.loginId(), req.email(), req.tin(), req.mobile(), req.birthDate());
        if (user.isEmpty() || "STAFF".equals(user.get().userType())) {
            return; // 📘 없는 계정·AD 계정이어도 "정보가 맞으면 인증번호를 보냈습니다"와 같은 응답
        }
        String code = String.format("%06d", RANDOM.nextInt(1_000_000));
        resets.saveCode(user.get().userId(), req.channel(), rules.hash(code)); // 원문 저장 안 함
        notifier.send(user.get(), code); // ✅ 이메일/문자 중 사용자가 고른 쪽 (⚠️ 채널별 발송 구현은 예시)
    }

    /** 2단계: 인증번호 확인 → 재설정 토큰 발급 */
    @Transactional
    public String verify(String loginId, String code) {
        UserAccount user = users.findByLoginId(loginId).orElseThrow(this::invalid);
        PasswordResetRepository.Row row = resets.find(user.userId()).orElseThrow(this::invalid);
        Duration valid = Duration.ofMinutes(policy.getInt(MFA_VALID_MINUTES, 10));
        if (row.codeHash() == null || row.sentAt().plus(valid).isBefore(Instant.now())) {
            resets.delete(user.userId());
            throw new LoginFailedException("reset_code_expired", "인증번호가 만료되었습니다. 처음부터 다시 진행하세요.", Map.of(), 400);
        }
        if (!rules.matches(code, row.codeHash())) {
            int failed = resets.increaseFailCount(user.userId());
            int max = policy.getInt(MFA_MAX_FAIL, 5);
            if (failed >= max) {
                resets.delete(user.userId());
                throw new LoginFailedException("reset_code_locked", "인증번호를 여러 번 틀렸습니다. 처음부터 다시 진행하세요.", Map.of(), 400);
            }
            throw invalid();
        }
        String token = randomToken();
        resets.saveToken(user.userId(), rules.hash(token), Instant.now().plus(TOKEN_TTL));
        return token;
    }

    /** 3단계: 재설정 토큰 + 새 비밀번호 */
    @Transactional
    public void complete(String loginId, String token, String newPassword) {
        UserAccount user = users.findByLoginId(loginId).orElseThrow(this::invalid);
        PasswordResetRepository.Row row = resets.find(user.userId()).orElseThrow(this::invalid);
        if (row.tokenHash() == null || row.tokenExpiresAt() == null || row.tokenExpiresAt().isBefore(Instant.now())
                || !rules.matches(token, row.tokenHash())) {
            throw invalid();
        }
        rules.checkChangeable(user);
        rules.checkNotSameAsCurrent(user, newPassword); // ✅ 현재와 같은 비밀번호 금지 (서버 해시 비교)
        rules.checkPolicy(newPassword);
        users.updatePasswordHash(user.userId(), rules.hash(newPassword), user.userId());
        resets.delete(user.userId()); // 한 번만 쓰게
        // 📘 개선안: 재설정 후 기존 세션 끊기
    }

    private LoginFailedException invalid() {
        return new LoginFailedException("reset_invalid", "인증 정보가 올바르지 않습니다.", Map.of(), 400);
    }

    private static String randomToken() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
