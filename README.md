# cmj-security-server

> ⚠️ **참고용 예시 코드입니다.** 실제 프로젝트 코드가 아니며, 면접 대비를 위해 기억하는 구조와 대화로 확정한 사항을 바탕으로 다시 짠 것입니다.
> 의존성 다운로드가 막힌 환경에서 작성해 **컴파일·실행은 검증하지 않았습니다.**

## 역할
로그인 규칙 실행 서버. 사용자 조회 → 상태·잠금 → 비밀번호(AD / BCrypt) → 인사 상태 → MFA → 성공 처리(이력, Redis 세션). 실패 횟수·잠금·MFA 정책은 라벨(LOGIN_MAX_FAIL 등)로 관리.

비밀번호 변경·재설정 (`password` 패키지)
계정 잠금 (✅ 실패 횟수·실패 시각을 TB_USER에 저장, 해제 시각 컬럼 없이 '실패 시각 + 30분(라벨 LOGIN_LOCK_MINUTES)'으로 계산해 자동 해제, 지나면 UPDATE로 횟수 0 / ⚠️ MFA 잠금도 같은 컬럼은 예시)

로그인 실패·이력 (✅ 실패는 이력 없이 TB_USER.LOGIN_FAIL_CNT 횟수만 / ✅ 이력은 성공만: 시간·IP·브라우저 / 📘 실패 이력·반복 실패 알림·보관 기간 파기)
- ✅ 변경: 현재 비밀번호 확인 → 새 비밀번호가 현재와 같으면 거절(화면 + 서버 해시 비교) → 저장. AD 계정은 변경 불가. 최근 N개 이력 검사는 없었음
- ✅ 재설정: 이메일/문자 선택 → 아이디·이메일·TIN·휴대전화번호·생년월일 일치 확인 → 인증 → 새 비밀번호. 포털 앱은 로그인한 사용자만 들어갈 수 있어서 시큐리티 서버에 작성
- ✅ AD 로그인 실패가 일반 문구로만 보였고 ELK에서 data 773을 찾음 / 📘 `AdAuthenticator`에서 773·532·775를 구분해 안내
- 📘 계정 열거 방지(같은 응답), 인증번호 해시·유효 시간·실패 횟수 제한, 변경 후 세션 끊기, 최근 N개 이력

## 빌드
```bash
# 1) 공통 라이브러리를 먼저 로컬에 배포 (cmj-common-security 저장소에서)
./gradlew publishToMavenLocal
# 2) 이 저장소 빌드
./gradlew build
```

## 이름 변경 안내
실제 고객사·국가를 드러내는 이름은 모두 `cmj-choiminjeong` 형태의 예시 이름으로 바꿨습니다.
- 고객사 이름 → `cmj-choiminjeong` (예: `cmj-choiminjeong 직원`, `ad.cmj-choiminjeong.example`, `hr-db.cmj-choiminjeong.internal`)
- 국가 시간대 → 설정값 `cmj.batch.zone` (예시 값 `Asia/Seoul`)
- 국가·정치 관련 설명 → "고객사 요청" 같은 일반 표현

## 관련 저장소
| 저장소 | 역할 |
|---|---|
| cmj-common-security | 공통 보안 라이브러리 (서버) — Redis 세션·요청마다 세션·권한 검사 |
| cmj-gateway | 게이트웨이 — JWT 서명·만료 확인 |
| cmj-auth-server | 토큰 발급 (OAuth2) |
| cmj-security-server | 로그인 규칙 |
| cmj-portal-app | 포털·관리자 API |
| cmj-spring-batch | 인사 동기화 배치 |
| cmj-redis | Redis에 저장할 값(라벨·공통 코드 등) 정의 + 기동 시 DB→Redis 적재 |
| cmj-frontend-common | 공통 화면 코드 |
| cmj-frontend-service | 업무 화면 코드 |

✅ 공통 라이브러리는 실제로 GitLab 패키지 저장소에 올려 썼음 (2026-11-27 확인). 예시는 로컬 실행용 mavenLocal.
