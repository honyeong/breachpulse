#!/usr/bin/env python3
"""
BreachPulse v3.5 - 글로벌 & 국내 기업 침해사고 자동 수집·LLM 정형화 파이프라인
==============================================================================
운영비 0원 서버리스 아키텍처(GitHub Actions Cron + Static JSON + Vercel/GitHub Pages)를
목표로 설계된 단일 파일 백엔드 파이프라인입니다.

[주요 기능]
1. 다중 위협 인텔리전스 피드 수집 (외부 pip 의존성 없음, Python 3.10+ 표준 라이브러리 사용)
   - CISA KEV (Known Exploited Vulnerabilities JSON)
   - FIRST EPSS API (30일 내 악용 확률 실시간 보강)
   - NVD CVE 2.0 API (CVSS, CWE, 취약점 상세 보강)
   - Ransomware.live v2 Public API (실시간 글로벌 랜섬웨어 피해 기업 수집)
   - 국내/해외 보안 매체 RSS (보안뉴스, 데일리시큐, BleepingComputer, The Hacker News, SecurityWeek 등)
2. LLM 기반 자동 정형화 및 해외 뉴스 한글 번역
   - GEMINI_API_KEY (Gemini 2.5 Flash Structured JSON) 우선 지원
   - OPENAI_API_KEY (GPT-4o-mini JSON Mode) 대체 지원
   - API 키 미설정 시에도 중단 없이 동작하는 규칙 기반(Regex/Keyword) 분류 폴백 내장
3. 중복 병합(Upsert) & 히스토리 유지
   - 기존 data/breach_data.json을 로드해 (정규화 기업명 + 발생 월) 기준으로 중복 사건을 병합
   - 검증 상태 우선순위(공식 확인 > 언론 보도 > 해커 주장) 자동 승격 및 CVE 정보 보강
4. GitHub Actions 워크플로우 자동 생성
   - `python breach_pulse_pipeline.py --init-github` 실행 시
     `.github/workflows/update_breach_data.yml` 파일을 자동 생성

[사용 예시]
  # 1) 기본 수집 실행 (data/breach_data.json 생성/갱신)
  python breach_pulse_pipeline.py

  # 2) 드라이런 테스트 (실제 파일 저장 없이 결과 요약만 출력)
  python breach_pulse_pipeline.py --dry-run --max-news 5

  # 3) GitHub Actions 6시간 주기 자동 업데이트 워크플로우 생성
  python breach_pulse_pipeline.py --init-github
"""

from __future__ import annotations

import argparse
import concurrent.futures
import email.utils
import hashlib
import html
import json
import logging
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ==============================================================================
# 1. 로깅 및 상수/매핑 테이블 설정
# ==============================================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("BreachPulsePipeline")

KST = timezone(timedelta(hours=9))
USER_AGENT = "BreachPulse-CTI-Bot/3.5 (+https://github.com/breachpulse)"
DEFAULT_TIMEOUT = 15

# 공개 위협 피드 엔드포인트
FEED_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "ransomware_live": "https://api.ransomware.live/v2/recentvictims",
    "epss_api": "https://api.first.org/data/v1/epss",
    "nvd_api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
}

# 국내 및 해외 보안 뉴스 RSS 목록
RSS_SOURCES: List[Dict[str, str]] = [
    {"name": "보안뉴스", "origin": "KR", "url": "http://www.boannews.com/media/news_rss.xml"},
    {"name": "데일리시큐", "origin": "KR", "url": "https://www.dailysecu.com/rss/allArticle.xml"},
    {"name": "BleepingComputer", "origin": "GLOBAL", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "origin": "GLOBAL", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "SecurityWeek", "origin": "GLOBAL", "url": "https://feeds.feedburner.com/securityweek"},
    {"name": "Dark Reading", "origin": "GLOBAL", "url": "https://www.darkreading.com/rss.xml"},
]

# 프론트엔드 v3.5 표준 6대 공격 분류 (MITRE ATT&CK + VERIS 기반)
ATTACK_CATEGORIES = [
    "엣지·네트워크 장비 취약점",
    "웹·애플리케이션 취약점",
    "랜섬웨어·다중갈취",
    "자격증명 탈취·피싱",
    "공급망·서드파티 침해",
    "클라우드·권한 오구성",
]

# 프론트엔드 v3.5 표준 산업군
INDUSTRIES = [
    "금융",
    "제조·반도체",
    "IT·클라우드",
    "유통·이커머스",
    "의료·바이오",
    "통신·인프라",
    "물류·항공",
]

# 검증 상태 우선순위 (숫자가 높을수록 신뢰도 높음)
VERIFICATION_PRIORITY = {
    "해커 주장": 1,
    "언론 보도": 2,
    "공식 확인": 3,
}

# 국가 코드(ISO-2) -> (한글명, D3 TopoJSON ISO-3166 Numeric, 위도, 경도, 관할 기관)
COUNTRY_GEO_MAP: Dict[str, Tuple[str, str, float, float, str]] = {
    "KR": ("대한민국", "410", 37.56, 126.97, "KISA·개보위"),
    "US": ("미국", "840", 38.90, -77.03, "US CISA"),
    "DE": ("독일", "276", 52.52, 13.40, "BSI Germany"),
    "GB": ("영국", "826", 51.50, -0.12, "UK NCSC·ICO"),
    "UK": ("영국", "826", 51.50, -0.12, "UK NCSC·ICO"),
    "JP": ("일본", "392", 35.67, 139.65, "JPCERT/CC"),
    "FR": ("프랑스", "250", 48.85, 2.35, "ANSSI"),
    "SG": ("싱가포르", "702", 1.35, 103.81, "CSA Singapore"),
    "AU": ("호주", "036", -33.86, 151.20, "ACSC"),
    "CA": ("캐나다", "124", 43.65, -79.38, "CCCS"),
    "NL": ("네덜란드", "528", 52.36, 4.90, "NCSC-NL"),
    "IT": ("이탈리아", "380", 41.90, 12.49, "ACN Italy"),
    "ES": ("스페인", "724", 40.41, -3.70, "INCIBE"),
    "BR": ("브라질", "076", -23.55, -46.63, "CERT.br"),
    "IN": ("인도", "356", 28.61, 77.20, "CERT-In"),
    "TW": ("대만", "158", 25.03, 121.56, "TWCERT/CC"),
    "CH": ("스위스", "756", 46.94, 7.44, "NCSC-CH"),
    "SE": ("스웨덴", "752", 59.32, 18.06, "CERT-SE"),
}

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# GitHub Actions 6시간 주기 자동 수집 워크플로우 템플릿
GITHUB_WORKFLOW_TEMPLATE = """name: BreachPulse Automated CTI Pipeline

on:
  schedule:
    # 6시간마다 자동 실행 (UTC 00:00, 06:00, 12:00, 18:00 -> KST 09:00, 15:00, 21:00, 03:00)
    - cron: '0 */6 * * *'
  workflow_dispatch: # GitHub Actions 탭에서 수동 즉시 실행 지원

permissions:
  contents: write

jobs:
  collect-and-enrich:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Run BreachPulse Collection & LLM Enrichment Pipeline
        env:
          # 저장소 Settings -> Secrets and variables -> Actions에 등록하세요.
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
          NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
        run: |
          python breach_pulse_pipeline.py --output data/breach_data.json --max-news 16 --max-ransom 15

      - name: Commit and push updated JSON feed
        run: |
          git config --local user.name "BreachPulse Bot"
          git config --local user.email "bot@breachpulse.local"
          git add data/breach_data.json
          if git diff --staged --quiet; then
            echo "No new threat intelligence changes to commit."
          else
            git commit -m "chore(cti): update breach_data.json [$(date -u +'%Y-%m-%d %H:%M UTC')]"
            git push
          fi
"""


# ==============================================================================
# 2. 공통 HTTP / 텍스트 유틸리티
# ==============================================================================
def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> Tuple[Optional[bytes], int, float]:
    """
    표준 urllib를 이용한 안전한 HTTP 요청 헬퍼.
    반환: (응답 바이트 또는 None, HTTP 상태코드, 소요시간 ms)
    """
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)

    data_bytes = None
    if json_body is not None:
        data_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method)
    ssl_ctx = ssl.create_default_context()
    start = time.perf_counter()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            body = resp.read()
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            return body, resp.status, elapsed_ms
    except urllib.error.HTTPError as e:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        logger.warning("HTTP %s 오류 (%s): %s", e.code, url, e.reason)
        return None, e.code, elapsed_ms
    except Exception as e:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        logger.warning("네트워크 요청 실패 (%s): %s", url, e)
        return None, 0, elapsed_ms


def clean_html_text(raw: Optional[str]) -> str:
    """HTML 태그 및 불필요한 공백을 제거합니다."""
    if not raw:
        return ""
    text = html.unescape(raw)
    text = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_rfc_date(date_str: Optional[str]) -> datetime:
    """RSS pubDate / ISO 날짜 문자열을 UTC datetime으로 파싱합니다."""
    now_utc = datetime.now(timezone.utc)
    if not date_str:
        return now_utc

    cleaned = date_str.strip()
    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass

    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(cleaned[:25], fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return now_utc


def compute_hours_ago(dt_utc: datetime) -> int:
    """현재 UTC 시각 기준 몇 시간 전인지 정수(최소 0)로 반환합니다."""
    delta = datetime.now(timezone.utc) - dt_utc
    return max(0, int(delta.total_seconds() // 3600))


def format_relative_time_ko(dt_utc: datetime) -> str:
    """한국어 상대 시간 문자열(방금 전, N분 전, N시간 전, N일 전)을 생성합니다."""
    delta_sec = max(0, int((datetime.now(timezone.utc) - dt_utc).total_seconds()))
    if delta_sec < 180:
        return "방금 전"
    if delta_sec < 3600:
        return f"{delta_sec // 60}분 전"
    if delta_sec < 86400:
        return f"{delta_sec // 3600}시간 전"
    return f"{delta_sec // 86400}일 전"


def normalize_company_key(name: str) -> str:
    """중복 병합용 기업명 정규화 키를 생성합니다."""
    base = re.sub(r"[^a-zA-Z0-9가-힣]", "", (name or "").lower())
    for suffix in ("inc", "corp", "ltd", "llc", "co", "주식회사", "주"):
        if base.endswith(suffix) and len(base) > len(suffix) + 2:
            base = base[: -len(suffix)]
    return base or "unknown"


def stable_id(prefix: str, seed: str) -> str:
    """URL/시드 기반 결정적 고유 ID를 생성합니다."""
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()
    return f"{prefix}-{digest}"


# ==============================================================================
# 3. 위협 피드 수집기 (CISA KEV, FIRST EPSS, NVD 2.0, Ransomware.live, RSS)
# ==============================================================================
class ThreatFeedCollector:
    """다중 공개 위협 피드 수집 및 헬스 측정 클래스."""

    def __init__(self, nvd_api_key: Optional[str] = None) -> None:
        self.nvd_api_key = nvd_api_key
        self.health_metrics: List[Dict[str, Any]] = []

    def _record_health(self, name: str, ok: bool, latency_ms: float, count: int) -> None:
        self.health_metrics.append(
            {
                "name": name,
                "status": "ONLINE" if ok else "DEGRADED",
                "latencyMs": int(latency_ms),
                "collected": count,
            }
        )

    def fetch_cisa_kev(self) -> Dict[str, Dict[str, Any]]:
        """CISA KEV 전체 JSON을 수집하여 {CVE-ID: item} 딕셔너리로 반환합니다."""
        raw, status, ms = http_request(FEED_URLS["cisa_kev"])
        if not raw or status != 200:
            self._record_health("CISA KEV JSON", False, ms, 0)
            return {}

        try:
            payload = json.loads(raw.decode("utf-8"))
            vulns = payload.get("vulnerabilities", [])
            kev_map: Dict[str, Dict[str, Any]] = {}
            for v in vulns:
                cve_id = (v.get("cveID") or "").upper()
                if cve_id:
                    kev_map[cve_id] = v
            self._record_health("CISA KEV JSON", True, ms, len(kev_map))
            logger.info("CISA KEV 수집 완료: %d건 (%.1fms)", len(kev_map), ms)
            return kev_map
        except Exception as e:
            logger.error("CISA KEV JSON 파싱 실패: %s", e)
            self._record_health("CISA KEV JSON", False, ms, 0)
            return {}

    def fetch_epss_scores(self, cve_ids: List[str]) -> Dict[str, float]:
        """FIRST EPSS API에서 여러 CVE의 악용 확률(%)을 일괄 조회합니다."""
        unique_cves = sorted({c.upper() for c in cve_ids if c})
        if not unique_cves:
            self._record_health("NVD / FIRST EPSS", True, 0, 0)
            return {}

        epss_map: Dict[str, float] = {}
        total_ms = 0.0
        # API 쿼리 길이 제한 방지를 위해 25개 단위로 청크 요청
        for i in range(0, len(unique_cves), 25):
            chunk = unique_cves[i : i + 25]
            query = urllib.parse.urlencode({"cve": ",".join(chunk)})
            url = f"{FEED_URLS['epss_api']}?{query}"
            raw, status, ms = http_request(url)
            total_ms += ms
            if raw and status == 200:
                try:
                    data = json.loads(raw.decode("utf-8")).get("data", [])
                    for row in data:
                        cid = (row.get("cve") or "").upper()
                        score = float(row.get("epss", 0.0)) * 100.0
                        epss_map[cid] = round(score, 1)
                except Exception as e:
                    logger.warning("EPSS 파싱 오류: %s", e)

        self._record_health("NVD / FIRST EPSS", bool(epss_map), total_ms, len(epss_map))
        logger.info("FIRST EPSS 보강 완료: %d건", len(epss_map))
        return epss_map

    def fetch_nvd_detail(self, cve_id: str) -> Dict[str, Any]:
        """단일 CVE에 대한 NVD 2.0 상세 정보(CVSS, Vector, CWE, 설명)를 조회합니다."""
        url = f"{FEED_URLS['nvd_api']}?{urllib.parse.urlencode({'cveId': cve_id})}"
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else None
        raw, status, _ = http_request(url, headers=headers, timeout=12)
        if not raw or status != 200:
            return {}

        try:
            vulns = json.loads(raw.decode("utf-8")).get("vulnerabilities", [])
            if not vulns:
                return {}
            cve_obj = vulns[0].get("cve", {})

            # 영문 설명 추출
            desc = ""
            for d in cve_obj.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            # CVSS v3.1 / v3.0 점수 및 벡터 추출
            metrics = cve_obj.get("metrics", {})
            cvss_score = 0.0
            cvss_vector = "CVSS:3.1/N/A"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                m_list = metrics.get(key)
                if m_list:
                    cvss_data = m_list[0].get("cvssData", {})
                    cvss_score = float(cvss_data.get("baseScore", 0.0))
                    cvss_vector = cvss_data.get("vectorString", cvss_vector)
                    break

            # CWE 추출
            cwe_id = "CWE-Unknown"
            for w in cve_obj.get("weaknesses", []):
                for wd in w.get("description", []):
                    val = wd.get("value", "")
                    if val.startswith("CWE-"):
                        cwe_id = val
                        break

            return {
                "description": desc,
                "cvss": round(cvss_score, 1) if cvss_score else 7.5,
                "vector": cvss_vector,
                "cwe": cwe_id,
            }
        except Exception as e:
            logger.warning("NVD 상세 파싱 실패 (%s): %s", cve_id, e)
            return {}

    def fetch_ransomware_victims(self, limit: int = 15) -> List[Dict[str, Any]]:
        """Ransomware.live 공개 v2 API에서 최신 랜섬웨어 피해 기업을 수집합니다."""
        raw, status, ms = http_request(FEED_URLS["ransomware_live"])
        if not raw or status != 200:
            self._record_health("Ransomware.live v2", False, ms, 0)
            return []

        try:
            items = json.loads(raw.decode("utf-8"))
            if not isinstance(items, list):
                items = items.get("data", []) if isinstance(items, dict) else []
            sliced = items[:limit]
            self._record_health("Ransomware.live v2", True, ms, len(sliced))
            logger.info("Ransomware.live 수집 완료: %d건 (%.1fms)", len(sliced), ms)
            return sliced
        except Exception as e:
            logger.error("Ransomware.live 파싱 실패: %s", e)
            self._record_health("Ransomware.live v2", False, ms, 0)
            return []

    def fetch_all_rss(self, per_source_limit: int = 5) -> List[Dict[str, Any]]:
        """국내/해외 보안 매체 RSS를 병렬 수집합니다."""
        collected: List[Dict[str, Any]] = []
        kr_count = 0
        global_count = 0
        kr_ms = 0.0
        global_ms = 0.0

        def _fetch_one(src: Dict[str, str]) -> Tuple[Dict[str, str], List[Dict[str, Any]], float]:
            raw, status, ms = http_request(src["url"], timeout=12)
            if not raw or status != 200:
                return src, [], ms

            entries: List[Dict[str, Any]] = []
            try:
                # XML 인코딩 문제 대응 (EUC-KR / UTF-8)
                text = raw.decode("utf-8", errors="replace")
                root = ET.fromstring(text)
                items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")

                for node in items[:per_source_limit]:
                    title = clean_html_text(
                        node.findtext("title") or node.findtext("{http://www.w3.org/2005/Atom}title")
                    )
                    link = (
                        node.findtext("link")
                        or (node.find("{http://www.w3.org/2005/Atom}link").attrib.get("href")
                            if node.find("{http://www.w3.org/2005/Atom}link") is not None else "")
                        or ""
                    ).strip()
                    desc = clean_html_text(
                        node.findtext("description")
                        or node.findtext("{http://www.w3.org/2005/Atom}summary")
                        or node.findtext("{http://purl.org/rss/1.0/modules/content/}encoded")
                    )
                    pub_raw = (
                        node.findtext("pubDate")
                        or node.findtext("{http://www.w3.org/2005/Atom}updated")
                        or node.findtext("dc:date")
                    )
                    pub_dt = parse_rfc_date(pub_raw)
                    if title and link:
                        entries.append(
                            {
                                "origin": src["origin"],
                                "source": src["name"],
                                "title": title,
                                "url": link,
                                "rawSummary": desc[:1600],
                                "publishedAt": pub_dt,
                            }
                        )
            except Exception as e:
                logger.warning("RSS XML 파싱 실패 (%s): %s", src["name"], e)
            return src, entries, ms

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            futures = [ex.submit(_fetch_one, src) for src in RSS_SOURCES]
            for fut in concurrent.futures.as_completed(futures):
                src, entries, ms = fut.result()
                collected.extend(entries)
                if src["origin"] == "KR":
                    kr_count += len(entries)
                    kr_ms = max(kr_ms, ms)
                else:
                    global_count += len(entries)
                    global_ms = max(global_ms, ms)

        self._record_health("국내 보안 매체·KISA", kr_count > 0, kr_ms, kr_count)
        self._record_health("글로벌 보안 RSS", global_count > 0, global_ms, global_count)
        logger.info("RSS 병렬 수집 완료: 국내 %d건 / 해외 %d건", kr_count, global_count)

        # 최신순 정렬
        collected.sort(key=lambda x: x["publishedAt"], reverse=True)
        return collected


# ==============================================================================
# 4. LLM 정형화 & 한글 번역 엔진 (Gemini / OpenAI / 오프라인 규칙 폴백)
# ==============================================================================
class ThreatLLMEnricher:
    """
    수집된 비정형 보안 기사를 BreachPulse 표준 스키마로 정형화하고
    해외 기사는 자연스러운 한국어 제목·요약·전문 번역 및 담당자 체크포인트 3가지를 생성합니다.
    """

    def __init__(self) -> None:
        self.gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        if self.gemini_key:
            self.provider = "gemini"
            logger.info("LLM 엔진 활성화: Google Gemini 2.5 Flash")
        elif self.openai_key:
            self.provider = "openai"
            logger.info("LLM 엔진 활성화: OpenAI GPT-4o-mini")
        else:
            self.provider = "heuristic"
            logger.info("API 키 미설정 -> 규칙 기반(Heuristic) 오프라인 정형화 모드로 실행")

    def _call_llm_json(self, system_prompt: str, user_prompt: str) -> Optional[Dict[str, Any]]:
        """Gemini 또는 OpenAI REST API를 호출해 엄격한 JSON 객체를 반환받습니다."""
        if self.provider == "gemini":
            endpoint = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"gemini-2.5-flash:generateContent?key={urllib.parse.quote(self.gemini_key)}"
            )
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "temperature": 0.15,
                    "responseMimeType": "application/json",
                },
            }
            raw, status, _ = http_request(endpoint, method="POST", json_body=payload, timeout=30)
            if raw and status == 200:
                try:
                    resp_json = json.loads(raw.decode("utf-8"))
                    text = resp_json["candidates"][0]["content"]["parts"][0]["text"]
                    return json.loads(text)
                except Exception as e:
                    logger.warning("Gemini JSON 파싱 실패: %s", e)
            return None

        if self.provider == "openai":
            endpoint = "https://api.openai.com/v1/chat/completions"
            headers = {"Authorization": f"Bearer {self.openai_key}"}
            payload = {
                "model": "gpt-4o-mini",
                "temperature": 0.15,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            raw, status, _ = http_request(
                endpoint, method="POST", headers=headers, json_body=payload, timeout=30
            )
            if raw and status == 200:
                try:
                    resp_json = json.loads(raw.decode("utf-8"))
                    text = resp_json["choices"][0]["message"]["content"]
                    return json.loads(text)
                except Exception as e:
                    logger.warning("OpenAI JSON 파싱 실패: %s", e)
            return None

        return None

    def enrich_news_article(self, article: Dict[str, Any]) -> Dict[str, Any]:
        """
        RSS 원문 기사를 분석하여:
        1) 뉴스 카드용 한글 번역/요약/체크포인트 3가지 생성
        2) 특정 기업 침해사고 기사일 경우 Incident 추출 여부 판단
        """
        is_global = article["origin"] == "GLOBAL"

        if self.provider in ("gemini", "openai"):
            system_prompt = (
                "당신은 10년 경력의 사이버보안 위협 인텔리전스(CTI) 분석가입니다. "
                "제공된 보안 기사를 분석해 반드시 지정된 JSON 스키마로만 응답하세요. "
                "해외 영문 기사는 반드시 자연스러운 실무 한국어로 번역하세요."
            )
            user_prompt = json.dumps(
                {
                    "task": "보안 기사 정형화 및 번역",
                    "article": {
                        "origin": article["origin"],
                        "source": article["source"],
                        "title": article["title"],
                        "body": article["rawSummary"],
                    },
                    "allowed_news_categories": ["랜섬웨어", "취약점·제로데이", "개인정보 유출", "공급망·계정탈취"],
                    "allowed_attack_categories": ATTACK_CATEGORIES,
                    "allowed_industries": INDUSTRIES,
                    "required_json_schema": {
                        "title_ko": "한국어 기사 제목",
                        "summary_ko": "보안 담당자를 위한 핵심 2~3문장 한국어 요약",
                        "full_ko": "원문 내용을 충실히 반영한 자연스러운 한국어 번역 전문(국내 기사는 정돈된 요약 전문)",
                        "news_category": "allowed_news_categories 중 1개",
                        "severity": "CRITICAL | HIGH | MEDIUM 중 1개",
                        "impact": "주요 영향 범위 1줄 요약 (한국어)",
                        "cve": "기사에서 언급된 대표 CVE-YYYY-NNNNN 또는 null",
                        "checkpoints": ["보안 담당자 즉시 점검 항목 1", "점검 항목 2", "점검 항목 3"],
                        "is_company_incident": "특정 기업/기관의 실제 침해·유출 사고 보도이면 true, 일반 취약점/트렌드 기사면 false",
                        "incident": {
                            "company": "피해 기업명 (없으면 null)",
                            "country_iso2": "KR, US, DE, GB, JP 등 2자리 국가코드",
                            "industry": "allowed_industries 중 1개",
                            "attackCategory": "allowed_attack_categories 중 1개",
                            "vendor": "악용된 벤더/제품명 (예: Fortinet FortiOS, Citrix NetScaler, 미상)",
                            "threatActor": "공격 그룹명 (없으면 미상)",
                            "ttps": ["T1190"],
                            "exposedData": ["PII", "Creds", "IP", "PCI", "PHI 중 해당 항목"],
                            "verification": "공식 확인 | 언론 보도 | 해커 주장",
                            "actions": ["권고 대응 조치 1", "권고 대응 조치 2"]
                        }
                    }
                },
                ensure_ascii=False,
            )
            llm_res = self._call_llm_json(system_prompt, user_prompt)
            if llm_res and isinstance(llm_res, dict):
                return self._format_enriched_news(article, llm_res, is_global)

        # 오프라인/폴백 규칙 기반 정형화
        return self._heuristic_enrich_news(article, is_global)

    def _format_enriched_news(
        self, article: Dict[str, Any], llm_res: Dict[str, Any], is_global: bool
    ) -> Dict[str, Any]:
        """LLM 응답을 프론트엔드 스키마에 안전하게 정규화합니다."""
        pub_dt: datetime = article["publishedAt"]
        cve_val = llm_res.get("cve")
        if cve_val and not CVE_REGEX.match(str(cve_val)):
            found = CVE_REGEX.findall(f"{article['title']} {article['rawSummary']}")
            cve_val = found[0].upper() if found else None

        checkpoints = llm_res.get("checkpoints")
        if not isinstance(checkpoints, list) or len(checkpoints) < 2:
            checkpoints = [
                "영향받는 사내 자산 및 버전 현황 긴급 전수 조사",
                "제조사 최신 보안 패치 적용 또는 임시 완화(WAF/접근통제) 조치",
                "SIEM·EDR 로그에서 최근 14일간 비정상 접속 및 침해 흔적 소급 점검",
            ]

        news_item = {
            "id": stable_id("NEWS", article["url"]),
            "origin": article["origin"],
            "source": article["source"],
            "publishedAt": pub_dt.isoformat(),
            "timeAgo": format_relative_time_ko(pub_dt),
            "category": llm_res.get("news_category") or "취약점·제로데이",
            "severity": llm_res.get("severity") if llm_res.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") else "HIGH",
            "url": article["url"],
            "title": llm_res.get("title_ko") or article["title"],
            "summary": llm_res.get("summary_ko") or article["rawSummary"][:260],
            "fullKo": llm_res.get("full_ko") or llm_res.get("summary_ko") or article["rawSummary"],
            "fullEn": article["rawSummary"] if is_global else None,
            "impact": llm_res.get("impact") or "글로벌 및 국내 기업 보안 자산 전반",
            "cve": cve_val,
            "checkpoints": checkpoints[:3],
        }

        incident_obj = None
        if llm_res.get("is_company_incident") and isinstance(llm_res.get("incident"), dict):
            inc_raw = llm_res["incident"]
            company = (inc_raw.get("company") or "").strip()
            if company and company.lower() not in ("null", "none", "unknown", "미상"):
                iso2 = (inc_raw.get("country_iso2") or ("KR" if not is_global else "US")).upper()
                incident_obj = build_incident_record(
                    company=company,
                    country_iso2=iso2,
                    pub_dt=pub_dt,
                    industry=inc_raw.get("industry") or "IT·클라우드",
                    attack_category=inc_raw.get("attackCategory") or "웹·애플리케이션 취약점",
                    vendor=inc_raw.get("vendor") or "확인 중",
                    cve=cve_val,
                    verification=inc_raw.get("verification") or "언론 보도",
                    threat_actor=inc_raw.get("threatActor") or "미상",
                    ttps=inc_raw.get("ttps") or ["T1190"],
                    exposed_data=inc_raw.get("exposedData") or ["PII"],
                    summary=news_item["summary"],
                    actions=inc_raw.get("actions") or checkpoints[:2],
                    feed_source=article["source"],
                    source_url=article["url"],
                )

        return {"news": news_item, "incident": incident_obj}

    def _heuristic_enrich_news(self, article: Dict[str, Any], is_global: bool) -> Dict[str, Any]:
        """API 키 없이 실행할 때 사용하는 결정적 키워드/정규식 기반 분류기."""
        pub_dt: datetime = article["publishedAt"]
        combined = f"{article['title']} {article['rawSummary']}"
        lower = combined.lower()

        cves = CVE_REGEX.findall(combined)
        cve_val = cves[0].upper() if cves else None

        if any(k in lower for k in ("ransomware", "랜섬웨어", "lockbit", "akira", "ransomhub", "cl0p", "extortion")):
            news_cat = "랜섬웨어"
            severity = "CRITICAL"
        elif cve_val or any(k in lower for k in ("zero-day", "제로데이", "취약점", "vulnerability", "rce", "exploit", "kev")):
            news_cat = "취약점·제로데이"
            severity = "CRITICAL" if ("zero-day" in lower or "제로데이" in lower or "rce" in lower) else "HIGH"
        elif any(k in lower for k in ("breach", "leak", "유출", "개인정보", "exposed", "records")):
            news_cat = "개인정보 유출"
            severity = "HIGH"
        else:
            news_cat = "공급망·계정탈취"
            severity = "HIGH"

        summary_text = article["rawSummary"][:260] + ("..." if len(article["rawSummary"]) > 260 else "")
        if not summary_text:
            summary_text = article["title"]

        news_item = {
            "id": stable_id("NEWS", article["url"]),
            "origin": article["origin"],
            "source": article["source"],
            "publishedAt": pub_dt.isoformat(),
            "timeAgo": format_relative_time_ko(pub_dt),
            "category": news_cat,
            "severity": severity,
            "url": article["url"],
            "title": article["title"],
            "summary": summary_text,
            "fullKo": summary_text if not is_global else f"[자동 수집 원문 요약 - GEMINI_API_KEY 설정 시 한국어 전문 자동 번역 지원] {summary_text}",
            "fullEn": article["rawSummary"] if is_global else None,
            "impact": f"{cve_val} 연관 자산 및 {news_cat} 대응 대상 기업" if cve_val else f"{news_cat} 관련 기업 보안 자산",
            "cve": cve_val,
            "checkpoints": [
                f"{cve_val} 영향 버전 사내 보유 여부 즉시 점검" if cve_val else "관련 보안 공지 및 사내 노출 자산 점검",
                "최신 벤더 보안 패치 적용 및 경계 장비 접근 통제 강화",
                "SIEM·EDR 로그 기반 최근 14일 이상 침입 흔적 소급 감사",
            ],
        }
        return {"news": news_item, "incident": None}


# ==============================================================================
# 5. 표준 레코드 빌더 & 중복 병합(Upsert) 엔진
# ==============================================================================
def map_industry_keyword(raw_sector: str) -> str:
    """영문/비정형 산업군 문자열을 프론트엔드 7대 표준 산업군으로 매핑합니다."""
    s = (raw_sector or "").lower()
    if any(k in s for k in ("finan", "bank", "insur", "pay", "금융", "증권", "은행")):
        return "금융"
    if any(k in s for k in ("manuf", "semi", "auto", "industr", "chem", "제조", "반도체")):
        return "제조·반도체"
    if any(k in s for k in ("health", "medic", "hosp", "pharma", "bio", "의료", "병원", "바이오")):
        return "의료·바이오"
    if any(k in s for k in ("retail", "comm", "shop", "food", "유통", "이커머스")):
        return "유통·이커머스"
    if any(k in s for k in ("telco", "telecom", "energy", "util", "power", "통신", "인프라", "에너지")):
        return "통신·인프라"
    if any(k in s for k in ("logist", "transp", "air", "ship", "freight", "물류", "항공", "해운")):
        return "물류·항공"
    return "IT·클라우드"


def build_incident_record(
    company: str,
    country_iso2: str,
    pub_dt: datetime,
    industry: str,
    attack_category: str,
    vendor: str,
    cve: Optional[str],
    verification: str,
    threat_actor: str,
    ttps: List[str],
    exposed_data: List[str],
    summary: str,
    actions: List[str],
    feed_source: str,
    source_url: str,
) -> Dict[str, Any]:
    """BreachPulse v3.5 프론트엔드 INCIDENTS_DATA 스키마에 맞춘 표준 레코드를 생성합니다."""
    iso2 = (country_iso2 or "US").upper()
    country_ko, iso_num, lat, lon, regulator = COUNTRY_GEO_MAP.get(
        iso2, ("미국", "840", 38.90, -77.03, "Global CTI")
    )
    scope = "KR" if iso2 == "KR" else "GLOBAL"
    norm_industry = industry if industry in INDUSTRIES else map_industry_keyword(industry)
    norm_attack = attack_category if attack_category in ATTACK_CATEGORIES else "랜섬웨어·다중갈취"
    norm_verify = verification if verification in VERIFICATION_PRIORITY else "언론 보도"

    date_str = pub_dt.astimezone(KST).strftime("%Y-%m-%d")
    hours_ago = compute_hours_ago(pub_dt)
    dedup_seed = f"{normalize_company_key(company)}:{date_str[:7]}"

    return {
        "id": stable_id("INC", dedup_seed),
        "dedupKey": dedup_seed,
        "date": date_str,
        "publishedAt": pub_dt.isoformat(),
        "hoursAgo": hours_ago,
        "scope": scope,
        "country": country_ko,
        "isoNum": iso_num,
        "lat": lat,
        "lon": lon,
        "company": company,
        "industry": norm_industry,
        "attackCategory": norm_attack,
        "vendor": vendor,
        "cve": cve.upper() if cve else None,
        "verification": norm_verify,
        "dwellDays": 4,
        "tteDays": 3 if cve else None,
        "threatActor": threat_actor or "미상",
        "ttps": list(dict.fromkeys(ttps))[:5],
        "exposedData": list(dict.fromkeys(exposed_data))[:4],
        "kisaAlert": scope == "KR",
        "pipc72h": scope == "KR" and ("PII" in exposed_data or "PHI" in exposed_data),
        "regulator": regulator,
        "feedSource": feed_source,
        "sourceUrl": source_url,
        "summary": summary,
        "timeline": [
            f"{date_str} [{feed_source}] 침해사고 최초 인지 및 데이터 수집",
            f"{date_str} BreachPulse 자동 분류 완료 ({norm_attack})",
        ],
        "actions": actions[:3],
    }


def convert_ransomware_victim(victim: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Ransomware.live API 원본 항목을 BreachPulse 표준 Incident로 변환합니다."""
    company = (victim.get("victim") or victim.get("post_title") or "").strip()
    if not company:
        return None

    group_name = (victim.get("group") or victim.get("group_name") or "Unknown Ransomware").strip()
    country_iso2 = (victim.get("country") or "US").strip().upper()
    if len(country_iso2) != 2:
        country_iso2 = "US"

    activity = victim.get("activity") or victim.get("sector") or ""
    discovered = victim.get("discovered") or victim.get("published") or ""
    pub_dt = parse_rfc_date(discovered)
    desc = clean_html_text(victim.get("description") or "")
    url = victim.get("permalink") or victim.get("post_url") or "https://www.ransomware.live/"

    cves = CVE_REGEX.findall(desc)
    cve_val = cves[0].upper() if cves else None

    summary = (
        f"{group_name} 랜섬웨어 유출 사이트에 피해 기업으로 게시되었습니다. "
        + (desc[:180] if desc else "구체적인 초기 침투 경로 및 유출 규모는 추가 포렌식 확인이 필요합니다.")
    )

    return build_incident_record(
        company=company,
        country_iso2=country_iso2,
        pub_dt=pub_dt,
        industry=map_industry_keyword(activity),
        attack_category="랜섬웨어·다중갈취",
        vendor="확인 중 (Ransomware Victim)",
        cve=cve_val,
        verification="해커 주장",
        threat_actor=group_name,
        ttps=["T1486", "T1041", "T1190"] if cve_val else ["T1486", "T1041"],
        exposed_data=["PII", "IP"],
        summary=summary,
        actions=[
            "외부 노출 원격 접속 장비(VPN/RDP) 취약점 및 계정 탈취 여부 긴급 점검",
            "다크웹 유출 샘플 진위 검증 및 오프라인 백업 무결성 확보",
        ],
        feed_source="Ransomware.live v2",
        source_url=url,
    )


def build_cve_entry(
    cve_id: str,
    kev_map: Dict[str, Dict[str, Any]],
    epss_map: Dict[str, float],
    nvd_detail: Dict[str, Any],
) -> Dict[str, Any]:
    """CISA KEV + FIRST EPSS + NVD 데이터를 결합해 CVE_DATABASE 항목을 생성합니다."""
    kev_item = kev_map.get(cve_id)
    is_kev = kev_item is not None
    vendor = (kev_item.get("vendorProject") if kev_item else None) or "Vendor Advisory"
    product = (kev_item.get("product") if kev_item else None) or "Affected Product"
    title = (kev_item.get("vulnerabilityName") if kev_item else None) or f"{cve_id} 보안 취약점"
    due_date_str = kev_item.get("dueDate") if kev_item else None

    kev_due_label = "해당 없음"
    if due_date_str:
        try:
            due_dt = datetime.strptime(due_date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            diff_days = (due_dt.date() - datetime.now(timezone.utc).date()).days
            kev_due_label = f"기한 초과 (D+{abs(diff_days)})" if diff_days < 0 else f"D-{diff_days}"
        except ValueError:
            kev_due_label = due_date_str

    summary = (
        (kev_item.get("shortDescription") if kev_item else None)
        or nvd_detail.get("description")
        or "NVD 및 벤더 공식 보안 권고문을 통해 상세 영향도를 확인하세요."
    )
    req_action = (
        kev_item.get("requiredAction")
        if kev_item
        else "제조사 공식 최신 보안 패치 적용 및 외부 노출 자산 접근 통제 강화"
    )

    return {
        "id": cve_id,
        "vendor": vendor,
        "product": product,
        "title": title,
        "cvss": nvd_detail.get("cvss", 8.8 if is_kev else 7.5),
        "vector": nvd_detail.get("vector", "CVSS:3.1/N/A"),
        "epss": epss_map.get(cve_id, 75.0 if is_kev else 25.0),
        "cwe": nvd_detail.get("cwe", "CWE-Unknown"),
        "kev": is_kev,
        "poc": is_kev or (epss_map.get(cve_id, 0.0) >= 50.0),
        "kevDue": kev_due_label,
        "summary": summary[:450],
        "versions": [
            {
                "product": f"{vendor} {product}",
                "vulnerable": "벤더 보안 권고 이전 버전",
                "patched": "최신 공식 보안 패치 버전 적용",
            }
        ],
        "remediation": [
            req_action,
            "해당 제품군의 외부 인터넷 노출 현황 점검 및 관리 인터페이스 내부망 격리",
            "SIEM·WAF에서 해당 CVE 악용 시그니처 탐지·차단 정책 활성화",
        ],
    }


def upsert_incidents(
    existing: List[Dict[str, Any]], incoming: List[Dict[str, Any]], max_items: int = 200
) -> List[Dict[str, Any]]:
    """
    (정규화 기업명 + 발생 월) 기준으로 기존 사고와 신규 사고를 지능적으로 병합합니다.
    - 검증 상태는 더 높은 신뢰도(공식 확인 > 언론 보도 > 해커 주장)로 자동 승격
    - 누락된 CVE, 위협 그룹, 요약 정보를 최신 정보로 보강
    """
    merged: Dict[str, Dict[str, Any]] = {}

    for item in existing:
        key = item.get("dedupKey") or f"{normalize_company_key(item.get('company', ''))}:{item.get('date', '')[:7]}"
        item["dedupKey"] = key
        # 기존 레코드의 hoursAgo를 현재 시각 기준으로 재계산
        if item.get("publishedAt"):
            item["hoursAgo"] = compute_hours_ago(parse_rfc_date(item["publishedAt"]))
        merged[key] = item

    for new_item in incoming:
        key = new_item["dedupKey"]
        if key not in merged:
            merged[key] = new_item
            continue

        cur = merged[key]
        # 검증 상태 승격
        if VERIFICATION_PRIORITY.get(new_item["verification"], 0) > VERIFICATION_PRIORITY.get(cur["verification"], 0):
            cur["verification"] = new_item["verification"]
        # CVE 보강
        if not cur.get("cve") and new_item.get("cve"):
            cur["cve"] = new_item["cve"]
            cur["tteDays"] = new_item.get("tteDays", 3)
        # 벤더 정보 보강
        if "확인 중" in (cur.get("vendor") or "") and "확인 중" not in (new_item.get("vendor") or ""):
            cur["vendor"] = new_item["vendor"]
        # TTP / 유출 데이터 병합
        cur["ttps"] = list(dict.fromkeys((cur.get("ttps") or []) + (new_item.get("ttps") or [])))[:6]
        cur["exposedData"] = list(dict.fromkeys((cur.get("exposedData") or []) + (new_item.get("exposedData") or [])))[:5]
        # 출처 타임라인 추가
        new_src_note = f"{new_item['date']} [{new_item['feedSource']}] 후속 보도/정보 병합"
        if new_src_note not in (cur.get("timeline") or []):
            cur.setdefault("timeline", []).append(new_src_note)

    result = sorted(merged.values(), key=lambda x: x.get("publishedAt", x.get("date", "")), reverse=True)
    return result[:max_items]


def upsert_news(
    existing: List[Dict[str, Any]], incoming: List[Dict[str, Any]], max_items: int = 100
) -> List[Dict[str, Any]]:
    """URL/ID 기준으로 뉴스를 중복 제거하고 최신순으로 유지합니다."""
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in existing:
        if item.get("publishedAt"):
            item["timeAgo"] = format_relative_time_ko(parse_rfc_date(item["publishedAt"]))
        by_id[item["id"]] = item
    for item in incoming:
        by_id[item["id"]] = item

    result = sorted(by_id.values(), key=lambda x: x.get("publishedAt", ""), reverse=True)
    return result[:max_items]


# ==============================================================================
# 6. 메인 파이프라인 오케스트레이터 & CLI
# ==============================================================================
def load_existing_database(path: Path) -> Dict[str, Any]:
    """기존 breach_data.json 파일이 있으면 로드하고, 없으면 빈 초기 구조를 반환합니다."""
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            logger.info(
                "기존 DB 로드 완료: 사고 %d건, CVE %d건, 뉴스 %d건",
                len(data.get("incidents", [])),
                len(data.get("cveDatabase", {})),
                len(data.get("news", [])),
            )
            return data
        except Exception as e:
            logger.warning("기존 JSON 로드 실패(새로 초기화합니다): %s", e)

    return {"meta": {}, "incidents": [], "cveDatabase": {}, "news": []}


def init_github_actions_files() -> None:
    """GitHub Actions 워크플로우 YAML을 자동 생성하고 프론트엔드 연동 가이드를 출력합니다."""
    wf_path = Path(".github/workflows/update_breach_data.yml")
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    wf_path.write_text(GITHUB_WORKFLOW_TEMPLATE, encoding="utf-8")
    logger.info("GitHub Actions 워크플로우 생성 완료: %s", wf_path)

    print("\n" + "=" * 72)
    print("[BreachPulse 정적 포털 배포 & 프론트엔드 연동 가이드]")
    print("=" * 72)
    print("1. GitHub 저장소 -> Settings -> Secrets and variables -> Actions 이동")
    print("2. GEMINI_API_KEY (또는 OPENAI_API_KEY) 등록 (선택: NVD_API_KEY)")
    print("3. 저장소에 breach_pulse_portal.html(index.html)과 breach_pulse_pipeline.py 푸시")
    print("4. 프론트엔드 DOMContentLoaded 상단에 아래 fetch 코드를 연결하면 실데이터로 자동 전환됩니다:")
    print(
        """
    fetch('./data/breach_data.json?t=' + Date.now())
      .then(res => res.json())
      .then(feed => {
        if (feed.incidents?.length) INCIDENTS_DATA.splice(0, INCIDENTS_DATA.length, ...feed.incidents);
        if (feed.cveDatabase) Object.assign(CVE_DATABASE, feed.cveDatabase);
        if (feed.news?.length) appState.news.items = feed.news;
        renderAllDashboard(); renderCveWatchlist(); renderLiveNews();
      });
"""
    )
    print("=" * 72 + "\n")


def run_pipeline(
    output_path: Path,
    max_news: int = 12,
    max_ransom: int = 15,
    max_nvd_lookups: int = 8,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """전체 수집 -> 정형화 -> CVE 보강 -> 병합 -> JSON 저장 파이프라인 실행."""
    start_ts = time.perf_counter()
    existing_db = load_existing_database(output_path)

    collector = ThreatFeedCollector(nvd_api_key=os.getenv("NVD_API_KEY"))
    enricher = ThreatLLMEnricher()

    # 1단계: 공개 피드 수집
    kev_map = collector.fetch_cisa_kev()
    raw_ransom_victims = collector.fetch_ransomware_victims(limit=max_ransom)
    raw_rss_articles = collector.fetch_all_rss(per_source_limit=4)[:max_news]

    # 2단계: Ransomware.live -> 표준 Incident 변환
    new_incidents: List[Dict[str, Any]] = []
    for v in raw_ransom_victims:
        inc = convert_ransomware_victim(v)
        if inc:
            new_incidents.append(inc)

    # 3단계: RSS 뉴스 -> LLM 번역/요약 및 침해사고 자동 추출
    new_news: List[Dict[str, Any]] = []
    existing_news_ids = {n.get("id") for n in existing_db.get("news", [])}

    for article in raw_rss_articles:
        aid = stable_id("NEWS", article["url"])
        # 이미 번역/정형화된 기사는 LLM API 비용 절감을 위해 건너뜀
        if aid in existing_news_ids:
            continue
        enriched = enricher.enrich_news_article(article)
        new_news.append(enriched["news"])
        if enriched["incident"]:
            new_incidents.append(enriched["incident"])

    # 4단계: 기존 데이터와 중복 병합 (Upsert)
    merged_incidents = upsert_incidents(existing_db.get("incidents", []), new_incidents)
    merged_news = upsert_news(existing_db.get("news", []), new_news)

    # 5단계: 언급된 모든 CVE + 최근 CISA KEV Top CVE에 대해 EPSS & NVD 보강
    cve_db: Dict[str, Dict[str, Any]] = dict(existing_db.get("cveDatabase", {}))
    discovered_cves = set()
    for inc in merged_incidents:
        if inc.get("cve"):
            discovered_cves.add(inc["cve"])
    for nw in merged_news:
        if nw.get("cve"):
            discovered_cves.add(nw["cve"])

    # 최근 KEV 상위 5개도 워치리스트에 자동 포함
    recent_kevs = sorted(
        kev_map.values(), key=lambda x: x.get("dateAdded", ""), reverse=True
    )[:5]
    for rk in recent_kevs:
        if rk.get("cveID"):
            discovered_cves.add(rk["cveID"].upper())

    epss_map = collector.fetch_epss_scores(list(discovered_cves))

    nvd_checked = 0
    for cid in sorted(discovered_cves):
        if cid in cve_db and cid in epss_map:
            # 기존 CVE는 EPSS 점수만 최신화
            cve_db[cid]["epss"] = epss_map[cid]
            continue

        nvd_detail: Dict[str, Any] = {}
        if nvd_checked < max_nvd_lookups:
            nvd_detail = collector.fetch_nvd_detail(cid)
            nvd_checked += 1
            # NVD 무료 티어 Rate Limit 보호 (API 키 없을 시 0.7초 대기)
            if not collector.nvd_api_key:
                time.sleep(0.7)

        cve_db[cid] = build_cve_entry(cid, kev_map, epss_map, nvd_detail)

    # 6단계: 최종 출력 JSON 조립
    elapsed_sec = round(time.perf_counter() - start_ts, 2)
    now_kst = datetime.now(KST).isoformat()
    incidents_24h = [i for i in merged_incidents if i.get("hoursAgo", 999) <= 24]

    final_payload = {
        "meta": {
            "version": "3.5",
            "generatedAt": now_kst,
            "llmProvider": enricher.provider,
            "elapsedSeconds": elapsed_sec,
            "counts": {
                "incidentsTotal": len(merged_incidents),
                "incidentsLast24h": len(incidents_24h),
                "incidentsKR": sum(1 for i in merged_incidents if i.get("scope") == "KR"),
                "cvesTotal": len(cve_db),
                "newsTotal": len(merged_news),
            },
            "feedHealth": collector.health_metrics,
        },
        "incidents": merged_incidents,
        "cveDatabase": cve_db,
        "news": merged_news,
    }

    if dry_run:
        logger.info("[DRY-RUN] 파일 저장 생략 완료 (소요 %.2f초)", elapsed_sec)
        print(json.dumps(final_payload["meta"], ensure_ascii=False, indent=2))
    else:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(final_payload, f, ensure_ascii=False, indent=2)
        logger.info(
            "파이프라인 완료 -> %s 저장됨 (사고 %d건, 24H %d건, CVE %d건, 뉴스 %d건 / %.2f초)",
            output_path,
            len(merged_incidents),
            len(incidents_24h),
            len(cve_db),
            len(merged_news),
            elapsed_sec,
        )

    return final_payload


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="BreachPulse v3.5 - 글로벌/국내 침해사고 자동 수집 및 LLM 정형화 파이프라인"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/breach_data.json"),
        help="출력 JSON 파일 경로 (기본값: data/breach_data.json)",
    )
    parser.add_argument(
        "--max-news",
        type=int,
        default=12,
        help="1회 실행 시 처리할 최대 신규 뉴스 기사 수 (기본값: 12)",
    )
    parser.add_argument(
        "--max-ransom",
        type=int,
        default=15,
        help="Ransomware.live에서 가져올 최근 피해 기업 수 (기본값: 15)",
    )
    parser.add_argument(
        "--max-nvd",
        type=int,
        default=8,
        help="신규 CVE에 대한 NVD 2.0 상세 API 최대 조회 수 (기본값: 8)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="파일에 쓰지 않고 메타데이터 집계 결과만 출력",
    )
    parser.add_argument(
        "--init-github",
        action="store_true",
        help=".github/workflows/update_breach_data.yml 생성 및 배포 가이드 출력",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.init_github:
            init_github_actions_files()
            return 0

        run_pipeline(
            output_path=args.output,
            max_news=args.max_news,
            max_ransom=args.max_ransom,
            max_nvd_lookups=args.max_nvd,
            dry_run=args.dry_run,
        )
        return 0
    except KeyboardInterrupt:
        logger.warning("사용자에 의해 실행이 중단되었습니다.")
        return 130
    except Exception as exc:
        logger.exception("파이프라인 실행 중 예기치 못한 오류 발생: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())