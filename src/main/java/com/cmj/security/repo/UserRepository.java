package com.cmj.security.repo;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.Optional;

@Repository
public class UserRepository {

    private static final String COLUMNS =
        "USER_ID, LOGIN_ID, USER_TYPE, PASSWORD_HASH, TIN, EMPLOYEE_NO, STATUS, MFA_YN, EMAIL, MOBILE";

    private static final RowMapper<UserAccount> MAPPER = (rs, i) -> new UserAccount(
        rs.getString("USER_ID"), rs.getString("LOGIN_ID"), rs.getString("USER_TYPE"),
        rs.getString("PASSWORD_HASH"), rs.getString("TIN"), rs.getString("EMPLOYEE_NO"), rs.getString("STATUS"),
        rs.getString("MFA_YN"), rs.getString("EMAIL"), rs.getString("MOBILE"));

    private final NamedParameterJdbcTemplate jdbc;

    public UserRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<UserAccount> findByLoginId(String loginId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM TB_USER WHERE LOGIN_ID = :v",
            Map.of("v", loginId), MAPPER).stream().findFirst();
    }

    /** ✅ 업무팀 요청 규칙: 납세자는 TIN으로도 로그인 */
    public Optional<UserAccount> findByTin(String tin) {
        return jdbc.query("SELECT " + COLUMNS + " FROM TB_USER WHERE TIN = :v AND USER_TYPE = 'TAXPAYER'",
            Map.of("v", tin), MAPPER).stream().findFirst();
    }

    public Optional<UserAccount> findById(String userId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM TB_USER WHERE USER_ID = :v",
            Map.of("v", userId), MAPPER).stream().findFirst();
    }

    /**
     * 비밀번호 재설정 본인 확인 (✅ 입력한 사용자 정보가 일치하는지 확인 — 아이디·이메일·TIN·휴대전화번호·생년월일)
     * ⚠️ 생년월일 컬럼(BIRTH_DT)과 TIN이 없는 사용자 유형의 처리는 예시
     */
    public Optional<UserAccount> findForReset(String loginId, String email, String tin, String mobile, String birthDate) {
        return jdbc.query("SELECT " + COLUMNS + " FROM TB_USER"
                + " WHERE LOGIN_ID = :loginId AND EMAIL = :email AND MOBILE = :mobile"
                + "   AND NVL(TIN, '-') = NVL(:tin, '-')"
                + "   AND BIRTH_DT = TO_DATE(:birthDate, 'YYYY-MM-DD')"
                + "   AND STATUS = 'ACTIVE'",
            Map.of("loginId", loginId, "email", email, "tin", tin == null ? "" : tin,
                   "mobile", mobile, "birthDate", birthDate), MAPPER).stream().findFirst();
    }

    /** 새 비밀번호 해시 저장 — 원문은 저장하지 않음 (✅ BCrypt) */
    public void updatePasswordHash(String userId, String newHash, String updId) {
        jdbc.update("""
            UPDATE TB_USER SET PASSWORD_HASH = :h, UPD_ID = :upd, UPD_DT = SYSTIMESTAMP
             WHERE USER_ID = :u""", Map.of("h", newHash, "u", userId, "upd", updId));
    }
}
