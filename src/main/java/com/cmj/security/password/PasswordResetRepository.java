package com.cmj.security.password;

import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * TB_PWD_RESET — 사용자당 한 행 (⚠️ 테이블 구조는 예시)
 *  인증번호 해시·전송 시각·틀린 횟수 + 인증 통과 후 발급하는 재설정 토큰 해시·만료 시각
 */
@Repository
public class PasswordResetRepository {

    private final NamedParameterJdbcTemplate jdbc;

    public PasswordResetRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record Row(String userId, String channel, String codeHash, Instant sentAt, int failCount,
                      String tokenHash, Instant tokenExpiresAt) {}

    public Optional<Row> find(String userId) {
        return jdbc.query("""
            SELECT USER_ID, CHANNEL, CODE_HASH, SENT_DT, FAIL_CNT, TOKEN_HASH, TOKEN_EXP_DT
              FROM TB_PWD_RESET WHERE USER_ID = :u""", Map.of("u", userId),
            (rs, i) -> new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getTimestamp(4).toInstant(),
                rs.getInt(5), rs.getString(6),
                rs.getTimestamp(7) == null ? null : rs.getTimestamp(7).toInstant()))
            .stream().findFirst();
    }

    public void saveCode(String userId, String channel, String codeHash) {
        jdbc.update("""
            MERGE INTO TB_PWD_RESET T
            USING (SELECT :u AS USER_ID FROM DUAL) S ON (T.USER_ID = S.USER_ID)
            WHEN MATCHED THEN UPDATE SET T.CHANNEL = :c, T.CODE_HASH = :h, T.SENT_DT = SYSTIMESTAMP,
                                         T.FAIL_CNT = 0, T.TOKEN_HASH = NULL, T.TOKEN_EXP_DT = NULL
            WHEN NOT MATCHED THEN INSERT (USER_ID, CHANNEL, CODE_HASH, SENT_DT, FAIL_CNT)
                                  VALUES (:u, :c, :h, SYSTIMESTAMP, 0)""",
            Map.of("u", userId, "c", channel, "h", codeHash));
    }

    public int increaseFailCount(String userId) {
        jdbc.update("UPDATE TB_PWD_RESET SET FAIL_CNT = FAIL_CNT + 1 WHERE USER_ID = :u", Map.of("u", userId));
        return find(userId).map(Row::failCount).orElse(0);
    }

    public void saveToken(String userId, String tokenHash, Instant expiresAt) {
        jdbc.update("""
            UPDATE TB_PWD_RESET SET CODE_HASH = NULL, TOKEN_HASH = :t, TOKEN_EXP_DT = :e WHERE USER_ID = :u""",
            Map.of("u", userId, "t", tokenHash, "e", Timestamp.from(expiresAt)));
    }

    public void delete(String userId) {
        jdbc.update("DELETE FROM TB_PWD_RESET WHERE USER_ID = :u", Map.of("u", userId));
    }
}
