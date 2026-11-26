package com.cmj.security.repo;

/**
 * TB_USER 한 행. 내부 직원·기관·납세자·세무 대리인을 한 테이블 + USER_TYPE으로 관리하는 형태 (⚠️ 구조는 예시)
 */
public record UserAccount(
    String userId,
    String loginId,
    String userType,      // STAFF / AGENCY / TAXPAYER / AGENT
    String passwordHash,  // STAFF(AD 로그인)는 null — ✅ AD 비밀번호는 우리 DB에 없음
    String tin,           // 납세자 고유번호 — ✅ TIN 로그인 (업무팀 요청 규칙)
    String employeeNo,    // STAFF만: 인사 DB 사번 → TB_HR_EMPLOYEE와 연결
    String status,        // ACTIVE / DISABLED
    String mfaYn,         // ✅ 사용자별 MFA 사용 여부 Y/N (관리자 화면·마이페이지에서 변경)
    String email,
    String mobile
) {}
