package com.cmj.security.password;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;
import com.cmj.security.login.LoginFailedException;

import java.util.Map;

/**
 * 비밀번호 변경·재설정 API (gateway를 거쳐 화면에서 직접 부름)
 *  - 변경  POST /api/security/password                     : 로그인 필요 (JWT sub = 사용자 ID)
 *  - 재설정 POST /api/security/password-reset/request|verify|complete : 로그인 전 → gateway permitAll
 * ⚠️ 주소는 예시
 */
@RestController
@RequestMapping("/api/security")
public class PasswordController {

    private final PasswordChangeService changeService;
    private final PasswordResetService resetService;

    public PasswordController(PasswordChangeService changeService, PasswordResetService resetService) {
        this.changeService = changeService;
        this.resetService = resetService;
    }

    public record ChangeRequest(String currentPassword, String newPassword) {}

    @PostMapping("/password")
    public ResponseEntity<Void> change(@AuthenticationPrincipal Jwt jwt, @RequestBody ChangeRequest req) {
        changeService.change(jwt.getSubject(), req.currentPassword(), req.newPassword());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/password-reset/request")
    public Map<String, String> request(@RequestBody PasswordResetService.ResetRequest req) {
        resetService.request(req);
        // 📘 계정이 없어도 같은 문구 (계정 열거 방지)
        return Map.of("message", "입력한 정보가 맞으면 선택한 방법으로 인증번호를 보냈습니다.");
    }

    public record VerifyRequest(String loginId, String code) {}

    @PostMapping("/password-reset/verify")
    public Map<String, String> verify(@RequestBody VerifyRequest req) {
        return Map.of("resetToken", resetService.verify(req.loginId(), req.code()));
    }

    public record CompleteRequest(String loginId, String resetToken, String newPassword) {}

    @PostMapping("/password-reset/complete")
    public ResponseEntity<Void> complete(@RequestBody CompleteRequest req) {
        resetService.complete(req.loginId(), req.resetToken(), req.newPassword());
        return ResponseEntity.noContent().build();
    }

    @ExceptionHandler(LoginFailedException.class)
    public ResponseEntity<Map<String, Object>> onFailed(LoginFailedException e) {
        return ResponseEntity.status(e.httpStatus())
            .body(Map.of("error", e.code(), "error_description", e.getMessage(), "params", e.params()));
    }
}
