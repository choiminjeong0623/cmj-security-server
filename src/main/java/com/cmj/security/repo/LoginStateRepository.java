package com.cmj.security.repo;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * ✅ 로그인 실패 횟수·잠금은 DB에 저장, ✅ 로그인 이력 기록(직접 개발), 인사 상태는 배치가 옮겨 온 TB_HR_EMPLOYEE
 */
@Repository
public class LoginStateRepository {

    private final NamedParameterJdbcTemplate jdbc;

    public LoginStateRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record FailState(int failCount, Instant lockedUntil) {
        public boolean isLocked() {
            return lockedUntil != null && lockedUntil.isAfter(Instant.now());
        }
    }

    public Optional<FailState> findFailState(String userId) {
        return jdbc.query("SELECT FAIL_CNT, LOCKED_UNTIL FROM TB_LOGIN_FAIL WHERE USER_ID = :u", Map.of("u", userId),
            (rs, i) -> new FailState(rs.getInt(1),
                rs.getTimestamp(2) == null ? null : rs.getTimestamp(2).toInstant())).stream().findFirst();
    }

    /** 실패 횟수 +1 하고 새 횟수를 돌려준다 (Oracle MERGE) */
    public int increaseFailCount(String userId) {
        jdbc.update("""
            MERGE INTO TB_LOGIN_FAIL T
            USING (SELECT :u AS USER_ID FROM DUAL) S ON (T.USER_ID = S.USER_ID)
            WHEN MATCHED THEN UPDATE SET T.FAIL_CNT = T.FAIL_CNT + 1, T.LAST_FAIL_DT = SYSTIMESTAMP
            WHEN NOT MATCHED THEN INSERT (USER_ID, FAIL_CNT, LAST_FAIL_DT) VALUES (:u, 1, SYSTIMESTAMP)""",
            Map.of("u", userId));
        return findFailState(userId).map(FailState::failCount).orElse(1);
    }

    /** 잠금: 비밀번호 실패·MFA 실패 모두 같은 잠금을 쓴다 (✅ MFA도 "비밀번호처럼" 막음) */
    public void lock(String userId, Instant until) {
        jdbc.update("""
            MERGE INTO TB_LOGIN_FAIL T
            USING (SELECT :u AS USER_ID FROM DUAL) S ON (T.USER_ID = S.USER_ID)
            WHEN MATCHED THEN UPDATE SET T.LOCKED_UNTIL = :t
            WHEN NOT MATCHED THEN INSERT (USER_ID, FAIL_CNT, LOCKED_UNTIL) VALUES (:u, 0, :t)""",
            Map.of("t", Timestamp.from(until), "u", userId));
    }

    public void resetFailCount(String userId) {
        jdbc.update("DELETE FROM TB_LOGIN_FAIL WHERE USER_ID = :u", Map.of("u", userId));
    }

    public void saveHistory(String userId, String loginId, String result, String reason, String clientIp) {
        jdbc.update("""
            INSERT INTO TB_LOGIN_HISTORY (HISTORY_ID, USER_ID, LOGIN_ID, RESULT, REASON, CLIENT_IP, REG_DT)
            VALUES (SEQ_LOGIN_HISTORY.NEXTVAL, :u, :l, :r, :why, :ip, SYSTIMESTAMP)""",
            new MapSqlParameterSource()
                .addValue("u", userId).addValue("l", loginId).addValue("r", result)
                .addValue("why", reason).addValue("ip", clientIp));
    }

    /** 인사 DB(MS SQL)에서 매일 현지 자정 배치로 옮겨 온 인사 상태 (✅ 직접 만든 배치) */
    public Optional<String> findHrStatus(String employeeNo) {
        if (employeeNo == null) return Optional.empty();
        return jdbc.queryForList("SELECT EMP_STATUS FROM TB_HR_EMPLOYEE WHERE EMPLOYEE_NO = :e",
            Map.of("e", employeeNo), String.class).stream().findFirst();
    }
}
