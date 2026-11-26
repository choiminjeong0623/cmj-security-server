package com.cmj.security.policy;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.Map;

/**
 * 로그인 정책 값을 코드에 박지 않고 "라벨"로 관리한다.
 * ✅ MFA 허용 횟수를 라벨로 관리해 관리자 페이지에서 바꿀 수 있게 함 (Q19)
 * ✅ 운영 중 실패 허용 횟수·잠금 해제 시간을 여러 번 바꿨던 경험 → 배포 없이 값만 바꾸면 됨
 *
 * 읽는 순서: Redis 해시 label:POLICY → 없으면 DB(TB_LABEL) → 그래도 없으면 기본값
 * ⚠️ 라벨 키 이름·저장 위치(Redis 해시)는 예시
 */
@Service
public class PolicyLabelService {

    public static final String LOGIN_MAX_FAIL = "LOGIN_MAX_FAIL";         // 비밀번호 실패 허용 횟수
    public static final String LOGIN_LOCK_MINUTES = "LOGIN_LOCK_MINUTES"; // 잠금 시간(분)
    public static final String MFA_MAX_FAIL = "MFA_MAX_FAIL";             // 인증번호 실패 허용 횟수
    public static final String MFA_VALID_MINUTES = "MFA_VALID_MINUTES";   // ✅ 인증번호 유효 시간 10분 (재발송 불가 시간과 같음)

    private static final String REDIS_KEY = "label:POLICY";

    private final StringRedisTemplate redis;
    private final NamedParameterJdbcTemplate jdbc;

    public PolicyLabelService(StringRedisTemplate redis, NamedParameterJdbcTemplate jdbc) {
        this.redis = redis;
        this.jdbc = jdbc;
    }

    public int getInt(String key, int defaultValue) {
        Object cached = redis.opsForHash().get(REDIS_KEY, key);
        String value = cached != null ? cached.toString() : jdbc.queryForList("""
                SELECT LABEL_TEXT FROM TB_LABEL
                 WHERE LABEL_GRP = 'POLICY' AND LANG_CD = 'SYS' AND LABEL_KEY = :k""",
            Map.of("k", key), String.class).stream().findFirst().orElse(null);
        try {
            return value == null ? defaultValue : Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return defaultValue; // 관리자가 숫자가 아닌 값을 넣었을 때 로그인이 멈추지 않도록
        }
    }
}
