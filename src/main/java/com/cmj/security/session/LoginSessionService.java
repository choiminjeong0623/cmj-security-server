package com.cmj.security.session;

import org.springframework.stereotype.Service;
import com.cmj.common.security.SessionBuilder;
import com.cmj.common.security.SessionData;
import com.cmj.common.security.SessionStore;

import java.util.UUID;

/**
 * 로그인 성공 시 Redis 세션을 만든다 = 실제 프로젝트의 setSession (✅ 코드가 있었고 DB DAO는 없었음)
 *
 *  - 새 sid 발급 → 사용자 정보·역할·화면 목록을 DB에서 한 번에 불러와 세션에 담음 (✅ Q2·Q7)
 *  - session:{userId} 키를 덮어쓰므로 먼저 로그인한 쪽은 sid가 달라져 다음 요청에서 튕김 (✅ Q5)
 * ⚠️ 세션 생성 위치(시큐리티 서버)는 예시. 실제로 어느 서버 코드였는지, 직접 개발했는지는 미확인.
 */
@Service
public class LoginSessionService {

    private final SessionBuilder builder;
    private final SessionStore store;

    public LoginSessionService(SessionBuilder builder, SessionStore store) {
        this.builder = builder;
        this.store = store;
    }

    public String start(String userId) {
        String sid = UUID.randomUUID().toString();
        SessionData session = builder.build(userId, sid, System.currentTimeMillis());
        store.save(session);
        return sid;
    }
}
