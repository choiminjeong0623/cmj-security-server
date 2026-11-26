package com.cmj.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Configuration
public class WebSecurityConfig {

    /**
     * 시큐리티 서버는 /internal/** 만 연다. OAuth 서버(Feign)만 부를 수 있게 공유 키로 막는다.
     * ⚠️ 실제 내부 호출 보호 방식은 미확인. 운영에서는 네트워크 정책·mTLS를 함께 쓰는 것이 일반적.
     */
    @Bean
    @org.springframework.core.annotation.Order(2)
    SecurityFilterChain filterChain(HttpSecurity http, @Value("${cmj.internal-api-key}") String key) throws Exception {
        http.securityMatcher("/internal/**")
            .csrf(c -> c.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a.anyRequest().permitAll())
            .addFilterBefore(new InternalKeyFilter(key), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * 화면이 gateway를 거쳐 직접 부르는 비밀번호 API
     *  - 재설정(로그인 전): 누구나 — ✅ 포털 앱은 로그인한 사용자만 들어갈 수 있어서 재설정은 시큐리티 서버에 둠
     *  - 변경(로그인 후): JWT 필요 (gateway와 같은 공개키로 서명·만료 확인)
     * 그 밖의 경로는 모두 거절
     */
    @Bean
    @org.springframework.core.annotation.Order(1)
    SecurityFilterChain passwordApiChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/api/security/**")
            .csrf(c -> c.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a
                .requestMatchers("/api/security/password-reset/**").permitAll()
                .requestMatchers("/api/security/password").authenticated()
                .anyRequest().denyAll())
            .oauth2ResourceServer(rs -> rs.jwt(jwt -> {}));
        return http.build();
    }

    /** 나머지 경로는 모두 거절 */
    @Bean
    @org.springframework.core.annotation.Order(3)
    SecurityFilterChain denyAllChain(HttpSecurity http) throws Exception {
        http.csrf(c -> c.disable()).authorizeHttpRequests(a -> a.anyRequest().denyAll());
        return http.build();
    }

    /**
     * ✅ 일반 계정(납세자·세무 대리인·기관) 비밀번호는 BCrypt 해시로 DB에 저장 (AD 사용자 비밀번호는 DB에 없음)
     * ✅ MFA 인증번호도 해시로 저장 → 같은 인코더 사용 (해시 방식 자체는 ⚠️ 예시)
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    static class InternalKeyFilter extends OncePerRequestFilter {
        private final byte[] expected;

        InternalKeyFilter(String key) {
            this.expected = key.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                throws ServletException, IOException {
            String given = req.getHeader("X-Internal-Key");
            if (given == null || !MessageDigest.isEqual(expected, given.getBytes(StandardCharsets.UTF_8))) {
                res.sendError(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
            chain.doFilter(req, res);
        }
    }
}
