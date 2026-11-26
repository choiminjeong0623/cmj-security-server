package com.cmj.security.repo;

import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * ✅ MFA 인증번호는 DB에 저장: 해시값 + 전송 시각 (+ 틀린 횟수)
 * 사용자당 한 행 (새로 보내면 덮어씀 → 이전 번호는 자동으로 무효)
 */
@Repository
public class MfaRepository {

    private final NamedParameterJdbcTemplate jdbc;

    public MfaRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record MfaCode(String codeHash, Instant sentAt, int failCount) {}

    public Optional<MfaCode> find(String userId) {
        return jdbc.query("SELECT CODE_HASH, SENT_DT, FAIL_CNT FROM TB_MFA_CODE WHERE USER_ID = :u",
            Map.of("u", userId),
            (rs, i) -> new MfaCode(rs.getString(1), rs.getTimestamp(2).toInstant(), rs.getInt(3)))
            .stream().findFirst();
    }

    public void save(String userId, String codeHash) {
        jdbc.update("""
            MERGE INTO TB_MFA_CODE T
            USING (SELECT :u AS USER_ID FROM DUAL) S ON (T.USER_ID = S.USER_ID)
            WHEN MATCHED THEN UPDATE SET T.CODE_HASH = :h, T.SENT_DT = SYSTIMESTAMP, T.FAIL_CNT = 0
            WHEN NOT MATCHED THEN INSERT (USER_ID, CODE_HASH, SENT_DT, FAIL_CNT) VALUES (:u, :h, SYSTIMESTAMP, 0)""",
            Map.of("u", userId, "h", codeHash));
    }

    public int increaseFailCount(String userId) {
        jdbc.update("UPDATE TB_MFA_CODE SET FAIL_CNT = FAIL_CNT + 1 WHERE USER_ID = :u", Map.of("u", userId));
        return find(userId).map(MfaCode::failCount).orElse(0);
    }

    /** 맞혔거나, 너무 많이 틀렸으면 지운다 (한 번만 쓰게) */
    public void delete(String userId) {
        jdbc.update("DELETE FROM TB_MFA_CODE WHERE USER_ID = :u", Map.of("u", userId));
    }
}
