package com.cmj.security.password;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.cmj.security.login.LoginFailedException;
import com.cmj.security.repo.UserAccount;
import com.cmj.security.repo.UserRepository;

import java.util.Map;

/**
 * 비밀번호 변경 (로그인한 사용자) — ✅ 직접 개발 (2026-11-26 확인)
 *  화면 입력: 현재 비밀번호 / 새 비밀번호 / 새 비밀번호 확인 (✅)
 *  ① AD 계정이면 거절 (✅ AD는 우리 시스템에서 못 바꿈)
 *  ② 현재 비밀번호가 틀리면 아예 못 바꿈 (✅)
 *  ③ 새 비밀번호 == 현재 비밀번호 → 거절 (✅ 화면 + 서버 해시 비교)
 *  ④ 새 해시 저장
 *  📘 개선안: 변경 후 다른 기기의 세션 끊기(Redis session 삭제·재로그인 유도), 변경 이력 기록
 */
@Service
public class PasswordChangeService {

    private final UserRepository users;
    private final PasswordRules rules;

    public PasswordChangeService(UserRepository users, PasswordRules rules) {
        this.users = users;
        this.rules = rules;
    }

    @Transactional
    public void change(String userId, String currentPassword, String newPassword) {
        UserAccount user = users.findById(userId)
            .orElseThrow(() -> new LoginFailedException("user_not_found", "사용자를 찾을 수 없습니다.", Map.of(), 404));
        rules.checkChangeable(user);                                   // ①
        if (!rules.matches(currentPassword, user.passwordHash())) {    // ②
            throw new LoginFailedException("current_password_invalid", "현재 비밀번호가 올바르지 않습니다.", Map.of(), 400);
        }
        rules.checkNotSameAsCurrent(user, newPassword);                // ③
        rules.checkPolicy(newPassword);
        users.updatePasswordHash(userId, rules.hash(newPassword), userId); // ④
    }
}
