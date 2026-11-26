package com.cmj.security.repo;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * 로그인 실패 횟수·잠금과 로그인 이력.
 * ✅ 실패는 이력 대신 사용자 계정 컬럼(TB_USER.LOGIN_FAIL_CNT)에 횟수만 남김 — 실패 이유는 저장하지 않음 (2026-11-26)
 * ⚠️ 잠금 해제 시각을 어디에 두었는지는 미확인 → 예시로 TB_USER.LOCK_UNTIL_DT
 * ✅ 로그인 이력(TB_LOGIN_HISTORY)은 성공할 때만, 시간·IP·브라우저 등 일반 항목 (직접 개발)
 * 📘 개선안: 실패도 시간·IP·이유와 함께 남기고, 같은 IP에서 짧은 시간에 실패가 많으면 알림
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
        return jdbc.query("SELECT LOGIN_FAIL_CNT, LOCK_UNTIL_DT FROM TB_USER WHERE USER_ID = :u", Map.of("u", userId),
            (rs, i) -> new FailState(rs.getInt(1),
                rs.getTimestamp(2) == null ? null : rs.getTimestamp(2).toInstant())).stream().findFirst();
    }

    /** ✅ 실패 횟수 +1 (사용자 계정 컬럼) 하고 새 횟수를 돌려준다 */
    public int increaseFailCount(String userId) {
        jdbc.update("UPDATE TB_USER SET LOGIN_FAIL_CNT = NVL(LOGIN_FAIL_CNT, 0) + 1 WHERE USER_ID = :u",
            Map.of("u", userId));
        return findFailState(userId).map(FailState::failCount).orElse(1);
    }

    /** 잠금: 비밀번호 실패·MFA 실패 모두 같은 잠금을 쓴다 (✅ MFA도 "비밀번호처럼" 막음) */
    public void lock(String userId, Instant until) {
        jdbc.update("UPDATE TB_USER SET LOCK_UNTIL_DT = :t WHERE USER_ID = :u",
            Map.of("t", Timestamp.from(until), "u", userId));
    }

    /** 로그인 성공 시 실패 횟수 0으로, 잠금 해제 */
    public void resetFailCount(String userId) {
        jdbc.update("UPDATE TB_USER SET LOGIN_FAIL_CNT = 0, LOCK_UNTIL_DT = NULL WHERE USER_ID = :u",
            Map.of("u", userId));
    }

    /** ✅ 로그인 성공 이력만 남김 — 시간(REG_DT), IP, 브라우저(User-Agent) */
    public void saveSuccessHistory(String userId, String loginId, String clientIp, String userAgent) {
        jdbc.update("""
            INSERT INTO TB_LOGIN_HISTORY (HISTORY_ID, USER_ID, LOGIN_ID, CLIENT_IP, USER_AGENT, LOGIN_DT)
            VALUES (SEQ_LOGIN_HISTORY.NEXTVAL, :u, :l, :ip, :ua, SYSTIMESTAMP)""",
            new MapSqlParameterSource()
                .addValue("u", userId).addValue("l", loginId)
                .addValue("ip", clientIp).addValue("ua", userAgent));
    }

    /** 인사 DB(MS SQL)에서 매일 현지 자정 배치로 옮겨 온 인사 상태 (✅ 직접 만든 배치) */
    public Optional<String> findHrStatus(String employeeNo) {
        if (employeeNo == null) return Optional.empty();
        return jdbc.queryForList("SELECT EMP_STATUS FROM TB_HR_EMPLOYEE WHERE EMPLOYEE_NO = :e",
            Map.of("e", employeeNo), String.class).stream().findFirst();
    }
}
