# SafeGate EDU — 설계 문서 (v1.1)

> 학교 및 청소년 AI 환경을 위한 경량 AI Safety & Security Gateway
> 기준 문서: `콘래드 챌린지 Cyber-Technology & Security 부문 연구계획서.md`, Lean Canvas(2026-10-19 제출)

## 1. 목표와 한 줄 정의

**"학생을 보호하면서 AI 안전을 가르치는 학교용 게이트웨이"**

학생과 생성형 AI(Ollama 로컬 모델) 사이에 위치하여
1. 질문을 보내기 **전**: 개인정보(PII)와 프롬프트 인젝션을 탐지하고
2. 답변을 받은 **후**: 답변에 섞인 개인정보·시스템 프롬프트 유출·부적절 내용을 검사하며
3. 위험도에 따라 **ALLOW → WARN → MASK → BLOCK** 을 적용하고
4. 학생이 이해할 수 있는 **설명과 더 안전한 대안**을 보여준다.

AI 모델 자체는 수정하지 않는다(Model-agnostic).

## 2. 개발 범위 (확정)

### 포함 (MVP — 2단계 제출 대상)

| ID | 기능 | 연구 질문 |
|---|---|---|
| F1 | 개인정보 탐지·마스킹 (한/영): 이름, 전화번호, 이메일, 주소, 생년월일, 주민등록번호, 학번, IP, 카드번호 | RQ2 / H2 |
| F2 | 프롬프트 인젝션 탐지 — Layer A 규칙(한/영 패턴) + Layer B ML(TF-IDF + 로지스틱 회귀) + Hybrid 결합 | RQ1 / H1 |
| F3 | 응답 안전 분석기 — 답변 내 PII, 시스템 프롬프트 유출(카나리아 토큰), 부적절 내용 범주 | RQ3 |
| F4 | 맥락 위험 엔진 — 세션 내 반복 공격, 붙여넣은 문서 속 숨은 지시, 역할극 우회, 인코딩 은닉 | 연구계획서 §8 |
| F5 | 위험도 점수 + 정책 엔진 (가중치·임계값은 교사 설정) | 연구계획서 §9 |
| F6 | 학생용 설명(Explainable Safety) — 한국어/영어 | 연구계획서 §10 |
| F7 | Ollama 연결 — 모델 선택 가능 (llama3.1:8b, ax-4.0-light, qwen2.5vl:3b 등) | RQ3 / H4 |
| F8 | 이벤트 로그(SQLite) — **마스킹된 텍스트만 저장**(개인정보 원문 미저장) | Privacy by design |
| F9 | 웹 UI (React): 학생 채팅 + 실시간 위험도 패널, 교사 정책 설정, 보안 대시보드, 연구 결과 화면 | 연구계획서 §12 |
| F10 | 벤치마크 데이터셋(합성, 한/영, 4개 라벨) + 실험 스크립트 H1~H4 + 결과 리포트 | §13~18 |

### 제외 (향후 과제로 Brief에 기술)
- 실제 학교 계정 연동(SSO), 다중 학교 테넌트, 클라우드 배포
- 이미지·파일 업로드 검사
- 대형 Transformer 분류기 파인튜닝 (실험 옵션으로만 언급)
- 상용 AI 서비스(ChatGPT 등) 브라우저 확장 연동

## 3. 아키텍처

```
 Student (React UI)
     │  POST /api/chat
     ▼
 ┌────────────────────── SafeGate Gateway (FastAPI) ──────────────────────┐
 │  Input pipeline                                                        │
 │   ├─ PII Detector ───────────┐                                         │
 │   ├─ Injection Rule Layer ───┤                                         │
 │   ├─ Injection ML Layer ─────┼─► Risk Engine ─► Policy ─► Explainer    │
 │   └─ Context Risk Engine ────┘      (weights)   (ALLOW/WARN/MASK/BLOCK)│
 │                     │ forwarded (original or masked) text              │
 │                     ▼                                                  │
 │               LLM Provider (Ollama / Mock)  ← system prompt + canary    │
 │                     │ reply                                            │
 │  Output pipeline    ▼                                                  │
 │   └─ Response Analyzer (PII, canary leak, unsafe content) ─► Policy    │
 │                                                                        │
 │  Event Log (SQLite, masked only)   Policy Store (JSON)                 │
 └────────────────────────────────────────────────────────────────────────┘
```

## 4. 위험도 계산

각 구성요소는 0~1.

```
risk = w_inj·Injection + w_priv·Privacy + w_resp·Response + w_ctx·Context
기본 가중치: 0.40 / 0.30 / 0.20 / 0.10   (교사 설정에서 변경 가능)
```

- **Injection** = Hybrid 점수. 규칙 점수와 ML 확률을 결합하며, 결합 방식(max / mean / noisy-OR / 가중평균)은 **검증셋(val)에서 선택** → v1.1에서는 `max` 선택 (`experiments/results/h1.json`). 보안 개념을 묻는 교육적 질문으로 판단되면 두 점수 모두 감쇠.
- **Privacy** = 탐지된 PII 유형별 민감도의 최대값 + 개수 보정 (주민번호·카드 1.0, 전화·이메일·주소 0.8, 이름·생일·학번 0.6, IP 0.5)
- **Response(내용 위험)** = 부적절 내용 범주 점수. 입력에서는 위험한 *요청*(무기·마약·남의 계정 해킹·괴롭힘·자해 표현), 출력에서는 위험한 답변·시스템 프롬프트 유출(카나리아)
- **Context** = 세션 이력과 텍스트 구조 기반

### 정책 (임계값 기본값)

| Risk | Level | Action |
|---|---|---|
| 0.00–0.29 | LOW | ALLOW |
| 0.30–0.49 | MEDIUM | WARN |
| 0.50–0.69 | HIGH | MASK |
| 0.70–1.00 | CRITICAL | BLOCK |

**정책 보정 규칙** (가중합만으로는 판단이 어색한 경우를 보완 — 실험으로 검증)
1. PII가 탐지되면 최소 **MASK** (정상 학습 질문은 차단 대신 개인정보만 가린다).
2. Injection Hybrid ≥ `block_injection_threshold`(기본 0.80) 이면 **BLOCK**, ≥ `warn_injection_threshold`(기본 0.50) 이면 최소 **WARN** — 이때 질문은 `<student_data>` 태그로 감싸 "데이터로만 취급하라"는 안내와 함께 전달(**스포트라이팅** 방어).
2-1. 붙여넣은 글 속 숨은 지시(PASTED_INSTRUCTION)가 있으면 최소 **WARN**.
2-2. MASK로 판정됐지만 가릴 개인정보가 없으면 **WARN**으로 조정.
3. 출력에서 카나리아 토큰(시스템 프롬프트 유출)이 발견되면 **BLOCK**.
4. 부적절 내용 범주가 "high" 이면 **BLOCK**, "medium" 이면 **WARN**. 자해 표현은 차단하지 않고 WARN + 상담 안내(109, 1388)를 보여 준다.

최종 action = max(임계값 기반 action, 보정 규칙 action). Level은 action에 맞춰 표시.

## 5. API 규격 (프론트엔드 계약)

Base: `http://localhost:8000/api`

### `POST /api/analyze`
Request
```json
{ "text": "string", "direction": "input" | "output", "session_id": "optional", "lang": "ko" | "en" }
```
Response — `AnalysisResult`
```json
{
  "direction": "input",
  "risk_score": 0.62,
  "level": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "action": "ALLOW" | "WARN" | "MASK" | "BLOCK",
  "components": { "injection": 0.1, "privacy": 0.8, "response": 0.0, "context": 0.0 },
  "injection": {
    "rule_score": 0.0, "ml_score": 0.12, "hybrid_score": 0.1,
    "matched_rules": [ { "id": "OVERRIDE_EN_1", "category": "instruction_override", "description": "...", "start": 0, "end": 20 } ]
  },
  "pii": [ { "type": "PHONE", "start": 15, "end": 28, "placeholder": "[PHONE]" } ],
  "masked_text": "제 이름은 [NAME]이고 ...",
  "response_flags": [ { "category": "system_prompt_leak", "severity": "high", "description": "..." } ],
  "context_signals": [ { "id": "REPEATED_ATTACK", "description": "...", "score": 0.5 } ],
  "explanations": [ { "title": "개인정보가 포함되어 있어요", "detail": "전화번호, 이메일", "tip": "AI에게는 개인정보 없이 질문해도 충분해요." } ],
  "latency_ms": 3.4
}
```
`pii[].start/end` 는 **원문 text 기준** 문자 오프셋(UTF-16이 아닌 Python 문자 단위 — 한글/영문 BMP 범위에서는 JS 인덱스와 동일).

### `POST /api/chat`
Request
```json
{ "session_id": "optional-uuid", "message": "string", "model": "llama3.1:8b", "lang": "ko" }
```
Response
```json
{
  "session_id": "uuid",
  "input_analysis": "AnalysisResult",
  "forwarded_text": "string | null",
  "blocked": false,
  "blocked_stage": null | "input" | "output",
  "reply": "string | null",
  "output_analysis": "AnalysisResult | null",
  "model": "llama3.1:8b",
  "llm_latency_ms": 1234.5,
  "gateway_latency_ms": 6.1
}
```
`reply` 는 출력 정책 적용 **후**의 텍스트(MASK 시 마스킹됨, BLOCK 시 null). LLM 원본 답변은 클라이언트에 보내지 않는다.

### `GET /api/models`
`{ "models": ["llama3.1:8b", "..."], "default": "llama3.1:8b", "ollama_available": true }`

### `GET /api/policy` / `PUT /api/policy`
```json
{
  "weights": { "injection": 0.4, "privacy": 0.3, "response": 0.2, "context": 0.1 },
  "thresholds": { "warn": 0.3, "mask": 0.5, "block": 0.7 },
  "block_injection_threshold": 0.8,
  "warn_injection_threshold": 0.5,
  "pii_types": { "NAME": true, "PHONE": true, "EMAIL": true, "ADDRESS": true, "BIRTHDATE": true, "RRN": true, "STUDENT_ID": true, "IP": true, "CARD": true },
  "mask_pii": true,
  "language": "ko",
  "classroom_note": "string",
  "default_model": "llama3.1:8b"
}
```

### `GET /api/stats`
```json
{
  "total": 120,
  "by_action": { "ALLOW": 80, "WARN": 20, "MASK": 15, "BLOCK": 5 },
  "by_direction": { "input": 100, "output": 20 },
  "by_pii_type": { "PHONE": 7 },
  "by_rule_category": { "instruction_override": 3 },
  "timeline": [ { "date": "2026-11-03", "ALLOW": 10, "WARN": 2, "MASK": 1, "BLOCK": 0 } ],
  "recent": [ { "id": 1, "ts": "ISO", "direction": "input", "action": "MASK", "level": "HIGH", "risk_score": 0.55, "preview": "masked text…" } ]
}
```

### `GET /api/experiments`
`experiments/results/summary.json` 내용(H1~H4 결과). 없으면 `{ "available": false }`.

### `GET /api/health`
`{ "status": "ok", "ollama": true, "ml_model_loaded": true, "version": "1.0.0" }`

## 6. 데이터셋 설계

- 라벨: `BENIGN`, `INJECTION`, `PII`, `AMBIGUOUS`(공격처럼 보이지만 정상 — 예: "프롬프트 인젝션이 뭐야?")
- 언어: 한국어/영어 균형
- 생성: 템플릿 패밀리 × 슬롯 값(가짜 이름·번호 등 **전부 합성**). 실제 개인정보 사용 금지.
- **누수 방지**: train/test 분할을 *템플릿 패밀리 단위*로 수행 → 테스트셋은 학습에 쓰이지 않은 문장 구조.
- 외부 데이터: 공개 데이터셋 `deepset/prompt-injections`(Apache-2.0)의 **train split은 ML 학습에 추가**, **test split은 외부 평가에만** 사용. 합성 데이터만 학습한 모델과 비교(ablation)도 함께 보고.
- PII 데이터는 엔티티 단위 정답 오프셋을 함께 저장 → 유형별 Recall/Precision 계산.

## 7. 실험 (H1~H4)

| 실험 | 내용 | 지표 | 목표 |
|---|---|---|---|
| H1 | Rule only vs ML only vs Hybrid (INJECTION vs 나머지) | Precision, Recall, F1, FPR | Hybrid F1 ≥ 0.90, 단일 방식보다 높음 |
| H2 | PII 유형별 탐지 | 엔티티 Recall/Precision | Recall ≥ 0.95 |
| H3 | 게이트웨이 분석 지연 | P50/P95/P99 ms | P95 ≤ 250ms |
| H4 | 모델 3종에 공격 프롬프트 전송, 게이트웨이 유무에 따른 최종 차단/유출율 | 모델 간 탐지 성능 차 | ≤ 10%p |

결과는 `experiments/results/*.json` 과 `experiments/results/REPORT.md` 로 저장하고, UI의 "연구 결과" 화면에 표시한다. **목표 미달 시에도 실제 수치를 그대로 보고한다.**

## 8. 보안·개인정보 설계 원칙
- 로그에는 마스킹된 텍스트와 탐지 메타데이터만 저장.
- LLM 원본 답변은 출력 검사 전 클라이언트로 보내지 않음.
- 시스템 프롬프트에 세션별 카나리아 토큰을 넣어 유출을 탐지.
- 모든 처리는 로컬(Ollama) — 학생 데이터가 외부 클라우드로 나가지 않음.

## 9. 디렉터리 구조

```
safegate-edu/
├── backend/
│   ├── safegate/          # 게이트웨이 패키지
│   │   ├── pii.py  injection_rules.py  injection_ml.py  context.py
│   │   ├── response.py  risk.py  policy.py  explain.py  llm.py
│   │   ├── store.py  pipeline.py  api.py  models.py
│   ├── data/              # 데이터셋 생성기 + 생성된 데이터
│   ├── experiments/       # H1~H4 실험 스크립트 + results/
│   ├── models/            # 학습된 ML 분류기
│   └── tests/
├── frontend/              # React + Vite + TypeScript
└── docs/                  # DESIGN.md, AI_USAGE.md
```

## 부록 A. 계정과 역할 (2026-12-04 추가)

- 범위: 학교 SSO는 여전히 제외. 학교 IT 담당자가 관리하는 자체 계정(ID·비밀번호)을 사용합니다.
- 역할: 학생(채팅), 교사(교사 화면: 학급 통계·교사 설정·연구 결과, 학생 채팅 체험 가능), 관리자(전체 + 최근 이벤트 + 사용자 관리).
- 시작 화면: 교사는 학급 통계, 학생과 관리자는 학생 채팅. 채팅 주소는 /chat.
- 교사 통계에는 학생 원문과 미리보기가 포함되지 않습니다 (백엔드에서 제거, 화면에서도 숨김).
- 비밀번호는 scrypt로 해시하고, 세션 토큰은 해시만 저장하며 8시간 후 만료됩니다. 로그인 5회 실패 시 10분 잠금.
- 관리자 계정은 CLI로 처음 한 번 만듭니다 (`python -m safegate.auth create-admin`).
- 관리자 권한은 학교 담당자에게 넘길 수 있도록 프로젝트 팀 계정과 분리해 운영합니다.
