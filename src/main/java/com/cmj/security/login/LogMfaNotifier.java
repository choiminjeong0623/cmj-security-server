package com.cmj.security.login;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import com.cmj.security.repo.UserAccount;

/** 예시용 발송기: 실제 SMS·이메일 대신 로그만 남긴다. 인증번호 원문은 로그에 남기지 않는다. */
@Component
public class LogMfaNotifier implements MfaService.MfaNotifier {

    private static final Logger log = LoggerFactory.getLogger(LogMfaNotifier.class);

    @Override
    public void send(UserAccount user, String code) {
        log.info("MFA code sent to user={} (email={}, mobile={})", user.userId(),
            user.email() != null, user.mobile() != null);
    }
}
