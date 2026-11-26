package com.cmj.security.login;

import java.util.Map;

/**
 * 로그인 실패 이유. code·params는 OAuth 서버(Feign ErrorDecoder)를 거쳐 화면까지 그대로 내려간다.
 * ✅ 화면은 실패 이유별로 메시지를 다르게 보여 줌 (Q18)
 *
 * code                  params                         화면 메시지(예)
 * invalid_credentials   remainingAttempts              아이디 또는 비밀번호가 올바르지 않습니다 (남은 횟수 n)
 * account_locked        unlockAtMillis                 계정이 잠겼습니다 (해제까지 남은 시간)
 * hr_status_blocked     -                              인사 상태로 로그인할 수 없습니다 (비밀번호가 맞은 뒤에만)
 * mfa_required          expiresInSeconds               인증번호를 입력하세요
 * mfa_resend_too_soon   retryAfterSeconds              아직 재발송할 수 없습니다
 * mfa_invalid           remainingAttempts              인증번호가 올바르지 않습니다
 * mfa_expired           -                              인증번호가 만료되었습니다
 */
public class LoginFailedException extends RuntimeException {

    private final String code;
    private final int httpStatus;
    private final Map<String, Object> params;

    public LoginFailedException(String code, String message) {
        this(code, message, Map.of(), 401);
    }

    public LoginFailedException(String code, String message, Map<String, Object> params) {
        this(code, message, params, 401);
    }

    public LoginFailedException(String code, String message, Map<String, Object> params, int httpStatus) {
        super(message);
        this.code = code;
        this.params = params;
        this.httpStatus = httpStatus;
    }

    public String code() { return code; }
    public int httpStatus() { return httpStatus; }
    public Map<String, Object> params() { return params; }
}
