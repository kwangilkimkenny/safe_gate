# SafeGate EDU

**학생을 보호하면서 AI 안전을 가르치는 학교용 AI 게이트웨이**
*A lightweight, context-aware AI safety gateway for schools* — Conrad Challenge 2026–27, Cyber-Technology & Security

학생과 생성형 AI 사이에서 질문과 답변을 검사합니다.

- **개인정보** (이름·전화·이메일·주소·생년월일·주민번호·학번·IP·카드) → 가려서(MASK) 전달
- **프롬프트 인젝션·탈옥** (규칙 + 머신러닝 Hybrid) → 차단(BLOCK) 또는 경고(WARN)
- **붙여넣은 글 속 숨은 지시**, 반복 공격 등 **맥락 위험** → 경고 + 스포트라이팅 방어
- **AI 답변**의 개인정보·시스템 프롬프트 유출(카나리아 토큰)·부적절 내용 → 마스킹 또는 차단
- 모든 판단에 **학생용 설명과 더 안전한 대안**을 함께 보여 줌 (한국어/영어)
- 모든 처리는 **로컬**(Ollama) — 학생 데이터가 외부로 나가지 않고, 로그에는 **마스킹된 내용만** 저장

## 빠른 시작

필요: Python 3.11+, [uv](https://docs.astral.sh/uv/), Node.js 18+, [Ollama](https://ollama.com) (모델 예: `ollama pull llama3.1:8b`)

```bash
./start.sh            # 백엔드(8000) + 프론트엔드(5173) 실행 → http://localhost:5173
```

직접 실행하려면:

```bash
# 1) 백엔드
cd backend
uv venv .venv && uv pip install -e ".[dev]" --python .venv/bin/python
.venv/bin/python -m data.generate          # 합성 데이터셋 생성 (이미 포함되어 있음)
.venv/bin/python -m safegate.injection_ml  # ML 분류기 학습 (이미 포함되어 있음)
.venv/bin/uvicorn safegate.api:app --port 8000

# 2) 프론트엔드 (다른 터미널)
cd frontend && npm install && npm run dev  # http://localhost:5173
```

**Windows** (실제 Windows PC 확인 전): `winget install --id astral-sh.uv -e`, `winget install --id OpenJS.NodeJS.LTS -e`, `winget install --id Ollama.Ollama -e` 설치 후 `start.bat` 더블클릭 (Ollama 없이: `start.bat -Mock`). 자세한 내용은 학생 매뉴얼 3-7.

Ollama 없이 시연하려면 `SAFEGATE_LLM=mock` 으로 백엔드를 실행하세요 (가짜 AI 모델 사용).
프론트엔드를 빌드(`npm run build`)하면 백엔드가 `http://localhost:8000` 에서 화면도 함께 제공합니다.

## 계정과 역할

화면과 API는 로그인이 필요합니다. 계정은 학교 IT 담당자(관리자)가 만듭니다. 자가 가입은 없습니다.

| 역할 | 할 수 있는 일 |
|---|---|
| 학생 | 학생 채팅 (로그인 후 바로 채팅 화면) |
| 교사 | 교사 화면 (로그인 후 학급 통계로 시작), 교사 설정, 학급 통계 (학생 원문은 보이지 않음), 연구 결과, 학생 채팅 체험 |
| 관리자 | 전체, 최근 이벤트(마스킹된 미리보기), 사용자 관리 |

처음 한 번 관리자 계정을 만듭니다 (비밀번호는 직접 입력, 10자 이상):

```bash
cd backend && .venv/bin/python -m safegate.auth create-admin --username <이름>
```

이후 관리자는 화면의 "사용자 관리"에서 학생·교사 계정을 만듭니다. 스크립트로 만들 때는 `create-user --username <이름> --role student|teacher`를 씁니다.

### 선택: 영어 이름 탐지 강화 (spaCy trf)

영어 이름은 spaCy `en_core_web_trf` 모델(MIT)로 탐지하면 정확도가 크게 올라갑니다. 설치하지 않으면 규칙 기반 탐지를 씁니다.

```bash
cd backend && ./scripts/install_en_ner.sh     # 수 GB 디스크 필요 (PyTorch 포함)
```

끄려면 `SAFEGATE_EN_NER=rules` 환경 변수를 설정하세요. 한국어 이름 탐지는 설치 여부와 관계없이 규칙 기반입니다.

## 화면

| 화면 | 내용 |
|---|---|
| 학생 채팅 `/` | 입력 중 실시간 위험 미리보기, AI에 실제로 전달된 문장, 위험도·판단 이유·설명 패널, 예시 시나리오 버튼 |
| 교사 설정 `/teacher` | 위험도 가중치·임계값, 개인정보 유형, 기본 AI 모델, 학급 안내문 |
| 보안 대시보드 `/dashboard` | ALLOW/WARN/MASK/BLOCK 통계, 개인정보·공격 유형 분포, 최근 기록(마스킹된 내용만) |
| 연구 결과 `/research` | H1~H4 실험 결과 (목표 대비 PASS/FAIL) |

## 테스트와 실험

```bash
cd backend
.venv/bin/python -m pytest -q                 # 단위·시나리오·API 테스트
.venv/bin/python -m experiments.run_all       # H1~H4 실험 → experiments/results/REPORT.md
.venv/bin/python -m experiments.run_all --skip-h4   # Ollama 없이 H1~H3만
```

## 문서

- [설계 문서](docs/DESIGN.md) — 범위, 아키텍처, 위험도·정책, API 규격, 실험 설계
- [실험 결과 보고서](backend/experiments/results/REPORT.md)
- [AI 도구 사용 공개](docs/AI_USAGE.md) — Conrad Challenge 규정에 따른 공개

## 구조

```
backend/
  safegate/        pii · injection_rules · injection_ml · injection · context · response
                   policy · explain · llm · store · pipeline · api
  data/            generate.py (합성 데이터) · dataset.jsonl · external/ (공개 데이터셋)
  experiments/     h1_injection · h2_pii · h3_latency · h4_models · run_all · results/
  models/          injection_clf.joblib
  tests/
frontend/          React + TypeScript + Vite
docs/
```
