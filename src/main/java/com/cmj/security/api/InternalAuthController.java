package com.cmj.security.api;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import com.cmj.security.login.LoginFailedException;
import com.cmj.security.login.LoginService;

import java.util.Map;

/** OAuth 서버(Feign)만 부르는 내부 API */
@RestController
@RequestMapping("/internal")
public class InternalAuthController {

    private final LoginService loginService;

    public InternalAuthController(LoginService loginService) {
        this.loginService = loginService;
    }

    @PostMapping("/auth/verify")
    public LoginService.LoginResult verify(@RequestBody LoginService.VerifyRequest req) {
        return loginService.verify(req);
    }

    @GetMapping("/users/{userId}/login-status")
    public LoginService.UserStatus loginStatus(@PathVariable String userId) {
        return loginService.currentStatus(userId);
    }

    /** 실패 이유를 code·message·params로 → OAuth 서버의 Feign ErrorDecoder가 받아 화면까지 전달 */
    @ExceptionHandler(LoginFailedException.class)
    public ResponseEntity<Map<String, Object>> onLoginFailed(LoginFailedException e) {
        return ResponseEntity.status(e.httpStatus())
            .body(Map.of("code", e.code(), "message", e.getMessage(), "params", e.params()));
    }
}
