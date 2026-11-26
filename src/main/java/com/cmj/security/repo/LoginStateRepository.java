package com.cmj.security.repo;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * 로그인 실패 횟수·잠금과 로그인 이력.
 * ✅ 실패는 이력 대신 사용자 계정 컬럼(TB_USER.LOGIN_FAIL_CNT)에 횟수만 남김 — 실패 이유는 저장하지 않음 (2026-11-26)
 * ✅ 실패한 순간 실패 횟수와 실패 시각을 둘 다 사용자 계정 컬럼에 저장 (2026-11-26) — 컬럼 이름(LOGIN_FAIL_CNT, LAST_FAIL_DT)은 예시
 * ✅ 잠금 해제 시각 컬럼은 따로 없음. 재시도할 때 "실패 횟수 >= 허용 횟수 그리고 지금 < 마지막 실패 시각 + 잠금 시간(라벨)"으로 계산 (2026-11-26)
 * ✅ 로그인 이력(TB_LOGIN_HISTORY)은 성공할 때만, 시간·IP·브라우저 등 일반 항목 (직접 개발)
 * 📘 개선안: 실패도 시간·IP·이유와 함께 남기고, 같은 IP에서 짧은 시간에 실패가 많으면 알림
 */
@Repository
public class LoginStateRepository {

    private final NamedParameterJdbcTemplate jdbc;

    public LoginStateRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** ✅ 사용자 계정 컬럼의 실패 횟수 + 마지막 실패 시각 */
    public record FailState(int failCount, Instant lastFailAt) {

        /** 잠겨 있으면 풀리는 시각, 아니면 empty — 해제 시각은 저장하지 않고 매번 계산 (✅ 2026-11-26) */
        public Optional<Instant> lockedUntil(int maxFail, int lockMinutes) {
            if (failCount < maxFail || lastFailAt == null) return Optional.empty();
            Instant until = lastFailAt.plus(Duration.ofMinutes(lockMinutes));
            return until.isAfter(Instant.now()) ? Optional.of(until) : Optional.empty();
        }

        /** 허용 횟수를 넘었지만 잠금 시간이 지난 상태 → 횟수를 0으로 되돌려야 함 */
        public boolean lockExpired(int maxFail, int lockMinutes) {
            return failCount >= maxFail && lockedUntil(maxFail, lockMinutes).isEmpty();
        }
    }

    public Optional<FailState> findFailState(String userId) {
        return jdbc.query("SELECT LOGIN_FAIL_CNT, LAST_FAIL_DT FROM TB_USER WHERE USER_ID = :u", Map.of("u", userId),
            (rs, i) -> new FailState(rs.getInt(1),
                rs.getTimestamp(2) == null ? null : rs.getTimestamp(2).toInstant())).stream().findFirst();
    }

    /** ✅ 실패한 순간: 실패 횟수 +1, 실패 시각 = 지금 (사용자 계정 컬럼, 2026-11-26) — 새 횟수를 돌려준다 */
    public int increaseFailCount(String userId) {
        jdbc.update("UPDATE TB_USER SET LOGIN_FAIL_CNT = NVL(LOGIN_FAIL_CNT, 0) + 1, LAST_FAIL_DT = SYSTIMESTAMP WHERE USER_ID = :u",
            Map.of("u", userId));
        return findFailState(userId).map(FailState::failCount).orElse(1);
    }

    /**
     * MFA 실패로 잠글 때: 비밀번호 실패와 같은 컬럼을 써서 "허용 횟수에 도달한 상태 + 실패 시각 = 지금"으로 만든다
     * ✅ MFA도 비밀번호처럼 여러 번 틀리면 로그인을 막음 / ⚠️ 같은 컬럼을 썼는지는 미확인 — 예시
     */
    public void markLockedNow(String userId, int maxFail) {
        jdbc.update("UPDATE TB_USER SET LOGIN_FAIL_CNT = GREATEST(NVL(LOGIN_FAIL_CNT, 0), :m), LAST_FAIL_DT = SYSTIMESTAMP WHERE USER_ID = :u",
            Map.of("m", maxFail, "u", userId));
    }

    /** ✅ 잠금 시간이 지났거나 로그인에 성공하면 UPDATE로 실패 횟수를 0으로 (2026-11-26) */
    public void resetFailCount(String userId) {
        jdbc.update("UPDATE TB_USER SET LOGIN_FAIL_CNT = 0, LAST_FAIL_DT = NULL WHERE USER_ID = :u",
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
