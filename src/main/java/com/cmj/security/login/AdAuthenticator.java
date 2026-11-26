package com.cmj.security.login;

import org.springframework.ldap.core.LdapTemplate;
import org.springframework.stereotype.Component;

import java.util.Map;

import static org.springframework.ldap.query.LdapQueryBuilder.query;

/**
 * ✅ cmj-choiminjeong 직원(STAFF)은 AD 계정으로 로그인. LdapTemplate.authenticate()로 true/false를 받는 방식.
 * ✅ AD 사용자 비밀번호는 우리 DB에 없음.
 */
@Component
public class AdAuthenticator {

    private final LdapTemplate ldapTemplate;

    public AdAuthenticator(LdapTemplate ldapTemplate) {
        this.ldapTemplate = ldapTemplate;
    }

    public boolean authenticate(String loginId, String password) {
        try {
            return ldapTemplate.authenticate(query().where("sAMAccountName").is(loginId), password);
        } catch (RuntimeException e) {
            // AD 연결 장애와 비밀번호 오류를 구분해야 원인 추적이 된다 (⚠️ 장애 처리 방식은 예시)
            throw new LoginFailedException("ad_unavailable", "사내 계정 인증 서버에 연결할 수 없습니다.", Map.of(), 503);
        }
    }
}
