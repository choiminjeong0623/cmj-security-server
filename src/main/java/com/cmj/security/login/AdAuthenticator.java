package com.cmj.security.login;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ldap.AuthenticationException;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.stereotype.Component;

import java.util.Map;

import static org.springframework.ldap.query.LdapQueryBuilder.query;

/**
 * ✅ cmj-choiminjeong 직원(STAFF)은 AD 계정으로 로그인. LdapTemplate.authenticate()로 true/false를 받는 방식.
 * ✅ AD 사용자 비밀번호는 우리 DB에 없음 → 우리 시스템에서 AD 비밀번호는 바꿀 수 없었음
 *
 * ✅ 실제 장애 (2026-11-26 확인): AD에서 비밀번호를 바꾼 직원이 로그인하지 못했는데,
 *    우리 쪽에서 걸러낼 메시지가 없어 화면에는 일반 문구("시스템 관리자에게 문의하세요")만 떴다.
 *    ELK 로그를 찾아보니 AD 오류 data 773(다음 로그인 때 비밀번호 변경 필요)이었고, 고객사 ICT가 수동으로 처리했다.
 *
 * 📘 개선안 (실제로 한 일이 아님): AD 바인드 실패 메시지의 세부 코드를 구분해 정확히 안내하고 로그로 남긴다.
 *    data 52e = 비밀번호 틀림 / 773 = 변경 필요 / 532 = 비밀번호 만료 / 775 = AD 계정 잠김
 */
@Component
public class AdAuthenticator {

    private static final Logger log = LoggerFactory.getLogger(AdAuthenticator.class);
    private final LdapTemplate ldapTemplate;

    public AdAuthenticator(LdapTemplate ldapTemplate) {
        this.ldapTemplate = ldapTemplate;
    }

    public boolean authenticate(String loginId, String password) {
        try {
            ldapTemplate.authenticate(query().where("sAMAccountName").is(loginId), password);
            return true;
        } catch (AuthenticationException e) {
            String detail = String.valueOf(e.getMessage());
            // 📘 세부 코드별 안내 — 원래는 여기서 구분 없이 실패 처리되어 원인을 ELK에서 직접 찾아야 했음
            if (detail.contains("data 773")) {
                log.warn("[AD] {} must change password (data 773)", loginId);
                throw new LoginFailedException("ad_password_must_change", "AD에서 비밀번호 변경이 필요합니다.", Map.of(), 401);
            }
            if (detail.contains("data 532")) {
                log.warn("[AD] {} password expired (data 532)", loginId);
                throw new LoginFailedException("ad_password_expired", "AD 비밀번호가 만료되었습니다.", Map.of(), 401);
            }
            if (detail.contains("data 775")) {
                log.warn("[AD] {} account locked in AD (data 775)", loginId);
                throw new LoginFailedException("ad_account_locked", "AD 계정이 잠겼습니다.", Map.of(), 401);
            }
            return false; // data 52e 등 → 일반 비밀번호 오류 (실패 횟수 처리는 LoginService)
        } catch (RuntimeException e) {
            // AD 연결 장애와 비밀번호 오류를 구분해야 원인 추적이 된다 (⚠️ 장애 처리 방식은 예시)
            throw new LoginFailedException("ad_unavailable", "사내 계정 인증 서버에 연결할 수 없습니다.", Map.of(), 503);
        }
    }
}
