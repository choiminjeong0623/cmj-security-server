package com.cmj.security.password;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import com.cmj.security.login.LoginFailedException;
import com.cmj.security.repo.UserAccount;

import java.util.Map;

/**
 * 비밀번호 변경·재설정이 같이 쓰는 서버 쪽 규칙.
 * ✅ 새 비밀번호가 현재 비밀번호와 같으면 저장 안 됨 — 화면에서도 막고, 서버에서도 해시로 비교·검증 (2026-11-26 확인)
 *    서버는 BCrypt 해시만 갖고 있으므로 "새 값 == 저장된 값"으로 비교할 수 없다 → matches()로 확인
 * ✅ 최근 N개 비밀번호 이력까지 막는 기능은 없었음
 *    📘 개선안: TB_PWD_HISTORY에 최근 N개 해시를 남기고 모두 matches()로 비교
 * ✅ AD 계정은 우리 시스템에서 비밀번호를 바꿀 수 없었음
 */
@Component
public class PasswordRules {

    private final PasswordEncoder encoder;

    public PasswordRules(PasswordEncoder encoder) {
        this.encoder = encoder;
    }

    public void checkChangeable(UserAccount user) {
        if ("STAFF".equals(user.userType())) {
            throw new LoginFailedException("ad_password_change_not_supported",
                "직원 계정(AD) 비밀번호는 이 화면에서 바꿀 수 없습니다.", Map.of(), 400);
        }
    }

    public void checkNotSameAsCurrent(UserAccount user, String newPassword) {
        if (user.passwordHash() != null && encoder.matches(newPassword, user.passwordHash())) {
            throw new LoginFailedException("password_same_as_current",
                "현재 비밀번호와 같은 비밀번호는 쓸 수 없습니다.", Map.of(), 400);
        }
    }

    /** 📘 비밀번호 규칙(길이·문자 종류) — 실제 규칙은 미확인, 예시 */
    public void checkPolicy(String newPassword) {
        if (newPassword == null || newPassword.length() < 8) {
            throw new LoginFailedException("password_policy", "비밀번호는 8자 이상이어야 합니다.", Map.of(), 400);
        }
    }

    public String hash(String raw) {
        return encoder.encode(raw);
    }

    public boolean matches(String raw, String hash) {
        return hash != null && encoder.matches(raw, hash);
    }
}
