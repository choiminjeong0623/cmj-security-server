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
}
