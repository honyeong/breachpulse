#!/usr/bin/env python3
"""
BreachPulse v4.7 - SQLite DB 기반 자동/수동 수집 파이프라인 & 내장 웹/API 서버
==============================================================================
외부 pip 패키지 설치 없이 Python 3.10+ 표준 라이브러리(sqlite3, http.server 등)만으로
실제 글로벌/국내 침해사고 데이터를 SQLite DB에 누적 저장하고, 자동 수집과
웹페이지 내 수동 업데이트 버튼 실행을 모두 지원합니다.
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
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ==============================================================================
# 1. 로깅 및 상수/매핑 설정
# ==============================================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("BreachPulse")

KST = timezone(timedelta(hours=9))
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 BreachPulse/4.7"
)
DEFAULT_TIMEOUT = 15

FEED_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "ransomware_live": "https://api.ransomware.live/v2/recentvictims",
    "epss_api": "https://api.first.org/data/v1/epss",
    "nvd_api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
}

RSS_SOURCES: List[Dict[str, str]] = [
    {"name": "보안뉴스", "origin": "KR", "url": "https://www.boannews.com/media/news_rss.xml"},
    {"name": "데일리시큐", "origin": "KR", "url": "https://www.dailysecu.com/rss/allArticle.xml"},
    {
        "name": "구글뉴스(국내침해사고)",
        "origin": "KR",
        "url": "https://news.google.com/rss/search?q=(%22%ED%95%B4%ED%82%B9%22+OR+%22%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4+%EC%9C%A0%EC%B6%9C%22+OR+%22%EC%B9%A8%ED%95%B4%EC%82%AC%EA%B3%A0%22+OR+%22%EB%9E%9C%EC%84%AC%EC%9B%A8%EC%96%B4%22+OR+%22%EC%A0%95%EB%B3%B4%EC%9C%A0%EC%B6%9C%22)+when:7d&hl=ko&gl=KR&ceid=KR:ko",
    },
    {
        "name": "구글뉴스(KISA·개보위)",
        "origin": "KR",
        "url": "https://news.google.com/rss/search?q=(KISA+OR+%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EC%9C%84%EC%9B%90%ED%9A%8C+OR+%EA%B0%9C%EB%B3%B4%EC%9C%84)+(%EC%9C%A0%EC%B6%9C+OR+%ED%95%B4%ED%82%B9+OR+%EA%B3%BC%EC%A7%95%EA%B8%88+OR+%EC%B9%A8%ED%95%B4)+when:7d&hl=ko&gl=KR&ceid=KR:ko",
    },
    {"name": "BleepingComputer", "origin": "GLOBAL", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "origin": "GLOBAL", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "SecurityWeek", "origin": "GLOBAL", "url": "https://feeds.feedburner.com/securityweek"},
    {"name": "Dark Reading", "origin": "GLOBAL", "url": "https://www.darkreading.com/rss.xml"},
    {"name": "The Record", "origin": "GLOBAL", "url": "https://therecord.media/feed"},
    {"name": "CISA Advisories", "origin": "GLOBAL", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"},
    {
        "name": "Google News(Global CTI)",
        "origin": "GLOBAL",
        "url": "https://news.google.com/rss/search?q=%22data+breach%22+OR+%22ransomware+attack%22+OR+%22zero-day+vulnerability%22+when:7d&hl=en-US&gl=US&ceid=US:en",
    },
]

ATTACK_CATEGORIES = [
    "엣지·네트워크 장비 취약점",
    "웹·애플리케이션 취약점",
    "랜섬웨어·다중갈취",
    "자격증명 탈취·피싱",
    "공급망·서드파티 침해",
    "클라우드·권한 오구성",
]

INDUSTRIES = [
    "금융",
    "제조·반도체",
    "IT·클라우드",
    "유통·이커머스",
    "의료·바이오",
    "통신·인프라",
    "물류·항공",
]

VERIFICATION_PRIORITY = {
    "해커 주장": 1,
    "언론 보도": 2,
    "공식 확인": 3,
}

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

KNOWN_VENDORS: List[Tuple[str, str]] = [
    ("fortinet", "Fortinet FortiOS"),
    ("fortios", "Fortinet FortiOS"),
    ("ivanti", "Ivanti Connect Secure"),
    ("palo alto", "Palo Alto PAN-OS"),
    ("pan-os", "Palo Alto PAN-OS"),
    ("cisco", "Cisco IOS/ASA"),
    ("citrix", "Citrix NetScaler"),
    ("netscaler", "Citrix NetScaler"),
    ("vmware", "VMware ESXi/vCenter"),
    ("microsoft", "Microsoft Exchange/365"),
    ("sharepoint", "Microsoft SharePoint"),
    ("exchange", "Microsoft Exchange"),
    ("oracle", "Oracle WebLogic/ERP"),
    ("sap", "SAP NetWeaver"),
    ("apache", "Apache HTTP/Tomcat"),
    ("wordpress", "WordPress CMS"),
    ("aws", "AWS Cloud"),
    ("azure", "Microsoft Azure"),
    ("snowflake", "Snowflake Cloud"),
    ("salesforce", "Salesforce CRM"),
    ("moveit", "Progress MOVEit"),
    ("sonicwall", "SonicWall VPN"),
    ("juniper", "Juniper Junos"),
    ("check point", "Check Point Gateway"),
    ("그룹웨어", "국내 그룹웨어"),
    ("전자결재", "전자결재 솔루션"),
    ("방화벽", "네트워크 방화벽"),
    ("vpn", "SSL VPN 장비"),
]

GITHUB_WORKFLOW_TEMPLATE = """name: BreachPulse Automated CTI Pipeline

on:
  push:
    branches: ["main"]
    paths-ignore:
      - "data/breach_data.json"
      - "data/breach_pulse.db"
  schedule:
    # 매 15분 (비혼잡 오프셋 7, 22, 37, 52분 - 정각/5분 혼잡으로 인한 GitHub 크론 누락 최소화)
    - cron: "7,22,37,52 * * * *"
  workflow_dispatch: # 웹페이지 수동 버튼 또는 외부 스케줄러(Cloudflare/cron-job.org) 호출 지원

permissions:
  contents: write
  pages: write
  id-token: write
  actions: read

concurrency:
  group: "pages"
  cancel-in-progress: false

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout latest main branch
        uses: actions/checkout@v4
        with:
          ref: main
          fetch-depth: 0

      - name: Set up Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Run BreachPulse SQLite DB & JSON Sync
        env:
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
          NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
        run: |
          python breach_pulse_pipeline.py --db data/breach_pulse.db --output data/breach_data.json --max-news 30 --max-ransom 12 --max-nvd 4
          python -c "import json; d=json.load(open('data/breach_data.json', encoding='utf-8')); print('Updated generatedAt:', d['meta'].get('generatedAt'), '| counts:', d['meta'].get('counts'))"

      - name: Commit and push updated DB and JSON feed (conflict-free)
        run: |
          git config --local user.name "BreachPulse Bot"
          git config --local user.email "bot@breachpulse.local"

          rm -rf /tmp/bp_sync
          mkdir -p /tmp/bp_sync
          [ -f data/breach_pulse.db ] && cp data/breach_pulse.db /tmp/bp_sync/breach_pulse.db
          [ -f data/breach_data.json ] && cp data/breach_data.json /tmp/bp_sync/breach_data.json

          PUSHED=false
          for attempt in 1 2 3; do
            git fetch origin main
            git reset --hard origin/main
            mkdir -p data
            [ -f /tmp/bp_sync/breach_pulse.db ] && cp /tmp/bp_sync/breach_pulse.db data/breach_pulse.db
            [ -f /tmp/bp_sync/breach_data.json ] && cp /tmp/bp_sync/breach_data.json data/breach_data.json

            git add data/breach_pulse.db data/breach_data.json
            if git diff --staged --quiet; then
              echo "No new threat intelligence changes to commit."
              PUSHED=true
              break
            fi

            git commit -m "chore(cti): sync SQLite DB & JSON [$(date -u +'%Y-%m-%d %H:%M UTC')]"
            if git push origin HEAD:main; then
              echo "Push succeeded on attempt $attempt"
              PUSHED=true
              break
            fi

            echo "Push rejected on attempt $attempt, retrying..."
            sleep 3
          done

          rm -rf /tmp/bp_sync
          if [ "$PUSHED" != "true" ]; then
            echo "ERROR: Failed to push after 3 attempts."
            exit 1
          fi

      - name: Stage static site files for GitHub Pages
        run: |
          rm -rf _site
          mkdir -p _site/data
          touch _site/.nojekyll
          if [ -f index.html ]; then
            cp index.html _site/index.html
          elif [ -f breach_pulse_portal.html ]; then
            cp breach_pulse_portal.html _site/index.html
          else
            echo "ERROR: index.html 또는 breach_pulse_portal.html 파일을 찾을 수 없습니다."
            exit 1
          fi
          if [ -f data/breach_data.json ]; then
            cp data/breach_data.json _site/data/breach_data.json
          fi
          ls -la _site _site/data

      - name: Setup GitHub Pages
        uses: actions/configure-pages@v5

      - name: Upload Pages artifact
        uses: actions/upload-pages-artifact@v5
        with:
          path: "_site"

  deploy:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - name: Wait for github-pages artifact indexing
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          for i in $(seq 1 12); do
            COUNT=$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/artifacts?name=github-pages" --jq '.total_count' 2>/dev/null || echo 0)
            echo "Artifact check $i/12: count=$COUNT"
            if [ "${COUNT:-0}" -ge 1 ]; then
              break
            fi
            sleep 3
          done

      - name: Deploy to GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v5
"""


# ==============================================================================
# 2. 공통 HTTP / 인코딩 / 날짜 유틸리티
# ==============================================================================
def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> Tuple[Optional[bytes], int, float]:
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
            return body, resp.status, round((time.perf_counter() - start) * 1000, 1)
    except urllib.error.HTTPError as e:
        logger.warning("HTTP %s 오류 (%s): %s", e.code, url, e.reason)
        return None, e.code, round((time.perf_counter() - start) * 1000, 1)
    except Exception as e:
        logger.warning("네트워크 요청 실패 (%s): %s", url, e)
        return None, 0, round((time.perf_counter() - start) * 1000, 1)


def decode_xml_bytes(raw: bytes) -> str:
    head = raw[:200].decode("ascii", errors="ignore").lower()
    if "euc-kr" in head or "ks_c_5601" in head or "cp949" in head:
        try:
            text = raw.decode("cp949")
            return re.sub(r'encoding=["\'][^"\']+["\']', 'encoding="utf-8"', text, count=1, flags=re.IGNORECASE)
        except Exception:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp949")
        except Exception:
            return raw.decode("utf-8", errors="replace")


def clean_html_text(raw: Optional[str]) -> str:
    if not raw:
        return ""
    text = html.unescape(raw)
    text = re.sub(r"<script[^>]*>.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def split_google_news_title(title: str, default_source: str) -> Tuple[str, str]:
    """구글뉴스 RSS 제목 끝의 ' - 언론사명'을 깔끔하게 분리."""
    if not default_source.startswith(("구글뉴스", "Google News")):
        return title, default_source
    if " - " in title:
        head, tail = title.rsplit(" - ", 1)
        if 2 <= len(tail.strip()) <= 35 and len(head.strip()) >= 8:
            return head.strip(), tail.strip()
    return title, default_source


def parse_rfc_date(date_str: Optional[str]) -> datetime:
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

    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(cleaned[:26], fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return now_utc


def compute_hours_ago(dt_utc: datetime) -> int:
    return max(0, int((datetime.now(timezone.utc) - dt_utc).total_seconds() // 3600))


def format_relative_time_ko(dt_utc: datetime) -> str:
    delta_sec = max(0, int((datetime.now(timezone.utc) - dt_utc).total_seconds()))
    if delta_sec < 180:
        return "방금 전"
    if delta_sec < 3600:
        return f"{delta_sec // 60}분 전"
    if delta_sec < 86400:
        return f"{delta_sec // 3600}시간 전"
    return f"{delta_sec // 86400}일 전"


def normalize_company_key(name: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9가-힣]", "", (name or "").lower())
    for suffix in ("inc", "corp", "ltd", "llc", "co", "주식회사", "주"):
        if base.endswith(suffix) and len(base) > len(suffix) + 2:
            base = base[: -len(suffix)]
    return base or "unknown"


def stable_id(prefix: str, seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()
    return f"{prefix}-{digest}"


# ==============================================================================
# 3. 규칙 기반 침해사고 탐지 / 국가·산업·6대 공격유형 정밀 분류기
# ==============================================================================
NON_INCIDENT_KEYWORDS = (
    "모집", "개최", "컨퍼런스", "세미나", "웨비나", "업무협약", "mou", "체결",
    "신제품", "출시", "수상", "선정", "채용", "인사발령", "인터뷰", "기고", "칼럼",
    "전시회", "박람회", "설명회", "교육과정", "자격증", "보고서 발간", "전망", "트렌드",
    "webinar", "podcast", "sponsored", "opinion", "best practices", "how to ",
    "buyer's guide", "funding", "raises $", "acquires", "partnership", "conference",
)

KR_INCIDENT_SIGNALS = (
    "해킹", "침해사고", "침해 사고", "개인정보 유출", "고객정보 유출", "정보 유출",
    "정보유출", "데이터 유출", "랜섬웨어", "계정 탈취", "악성코드 감염", "디도스",
    "ddos", "과징금", "과태료", "서버 침투", "웹쉘", "유출 사고", "유출 확인",
    "유출 피해", "공격받아", "공격 당해", "내부망 침투", "피싱 피해", "사이버 공격",
    "사이버공격", "무단 접속", "무단 접근", "취약점 악용", "제로데이 악용",
)

GLOBAL_INCIDENT_SIGNALS = (
    "data breach", "breached", "hacked", "ransomware attack", "cyberattack",
    "cyber attack", "discloses breach", "confirms breach", "exposed records",
    "stolen data", "data leak", "compromised", "extortion", "hit by",
    "suffers breach", "supply chain attack", "exploited in the wild",
    "zero-day attack", "unauthorized access", "customer data",
)

KR_COUNTRY_HINTS = (
    "국내", "한국", "우리나라", "개보위", "개인정보보호위원회", "kisa", "한국인터넷진흥원",
    "금감원", "금융감독원", "방통위", "과기정통부", "경찰청", "국정원", "금융보안원",
    "서울", "부산", "대구", "인천", "경기", "시청", "구청", "도청", "교육청",
    "만원", "억원", "만명", "만건", "국내 기업", "한국법인", "국산",
)

FOREIGN_COUNTRY_HINTS: List[Tuple[str, Tuple[str, ...]]] = [
    ("US", ("미국", "u.s.", "united states", "american", "fbi", "sec filing", "california", "texas", "new york")),
    ("GB", ("영국", "british", "uk ", "u.k.", "london", "ico ")),
    ("JP", ("일본", "japan", "japanese", "tokyo")),
    ("DE", ("독일", "germany", "german", "berlin")),
    ("FR", ("프랑스", "france", "french", "paris")),
    ("AU", ("호주", "australia", "australian", "sydney")),
    ("CA", ("캐나다", "canada", "canadian", "toronto")),
    ("SG", ("싱가포르", "singapore")),
    ("NL", ("네덜란드", "netherlands", "dutch")),
    ("IT", ("이탈리아", "italy", "italian")),
    ("ES", ("스페인", "spain", "spanish")),
    ("BR", ("브라질", "brazil", "brazilian")),
    ("IN", ("인도", "india", "indian")),
    ("TW", ("대만", "taiwan", "taiwanese")),
    ("CH", ("스위스", "switzerland", "swiss")),
    ("SE", ("스웨덴", "sweden", "swedish")),
]


def is_breach_incident_article(title: str, body: str, origin: str) -> bool:
    t_lower = (title or "").lower()
    combined = f"{title} {body[:600]}".lower()

    if any(bad in t_lower for bad in NON_INCIDENT_KEYWORDS):
        return False

    if origin == "KR":
        return any(sig in t_lower for sig in KR_INCIDENT_SIGNALS) or (
            sum(1 for sig in KR_INCIDENT_SIGNALS if sig in combined) >= 2
        )

    return any(sig in t_lower for sig in GLOBAL_INCIDENT_SIGNALS)


def detect_country_iso2(origin: str, title: str, body: str) -> str:
    combined = f"{title} {body[:500]}".lower()

    if origin == "KR":
        has_kr = any(k in combined for k in KR_COUNTRY_HINTS)
        if has_kr:
            return "KR"
        for iso2, hints in FOREIGN_COUNTRY_HINTS:
            if any(h in combined for h in hints):
                return iso2
        return "KR"

    if any(k in combined for k in ("south korea", "korean", "seoul", "sk telecom", "kakao", "naver", "samsung", "lg ", "hyundai")):
        return "KR"
    for iso2, hints in FOREIGN_COUNTRY_HINTS:
        if any(h in combined for h in hints):
            return iso2
    return "US"


def classify_attack_category(title: str, body: str, cve_val: Optional[str]) -> str:
    text = f"{title} {body[:700]}".lower()

    if any(k in text for k in (
        "vpn", "방화벽", "firewall", "fortinet", "fortios", "ivanti", "palo alto",
        "pan-os", "cisco", "juniper", "sonicwall", "citrix", "netscaler", "라우터",
        "router", "네트워크 장비", "엣지", "edge device", "gateway", "f5", "big-ip", "vmware", "esxi"
    )):
        return "엣지·네트워크 장비 취약점"

    if any(k in text for k in (
        "공급망", "supply chain", "서드파티", "third-party", "협력사", "위탁사", "외주",
        "오픈소스", "npm", "pypi", "패키지", "라이브러리", "유지보수 업체", "moveit", "msp"
    )):
        return "공급망·서드파티 침해"

    if any(k in text for k in (
        "클라우드", "cloud", "aws", "s3", "azure", "gcp", "버킷", "오구성", "misconfig",
        "접근통제", "접근 통제", "권한 설정", "공개 설정", "스토리지 노출", "db 노출",
        "elasticsearch", "mongodb", "firebase", "관리자 페이지 노출", "open database"
    )):
        return "클라우드·권한 오구성"

    if any(k in text for k in (
        "피싱", "phishing", "스미싱", "크리덴셜", "credential", "계정 탈취", "계정 유출",
        "비밀번호", "패스워드", "인포스틸러", "infostealer", "토큰 탈취", "세션 탈취",
        "oauth", "mfa", "사회공학", "social engineering", "사칭", "무차별 대입", "brute force", "내부자"
    )):
        return "자격증명 탈취·피싱"

    if any(k in text for k in (
        "랜섬웨어", "ransomware", "다중갈취", "extortion", "lockbit", "akira", "ransomhub",
        "cl0p", "blackcat", "alphv", "qilin", "medusa", "lynx", "dragonforce", "복호화", "몸값"
    )):
        return "랜섬웨어·다중갈취"

    if cve_val or any(k in text for k in (
        "웹쉘", "webshell", "sql", "xss", "rce", "원격 코드", "취약점", "제로데이", "zero-day",
        "홈페이지", "웹사이트", "웹서버", "api", "그룹웨어", "erp", "게시판", "개인정보 유출", "해킹"
    )):
        return "웹·애플리케이션 취약점"

    return "웹·애플리케이션 취약점"


def detect_vendor_from_text(text: str, attack_category: str) -> str:
    lower = (text or "").lower()
    for kw, label in KNOWN_VENDORS:
        if kw in lower:
            return label
    fallback_map = {
        "엣지·네트워크 장비 취약점": "네트워크·VPN 장비",
        "웹·애플리케이션 취약점": "웹 서비스·DB",
        "랜섬웨어·다중갈취": "랜섬웨어 침투 (확인 중)",
        "자격증명 탈취·피싱": "계정·인증 체계",
        "공급망·서드파티 침해": "서드파티·협력사 솔루션",
        "클라우드·권한 오구성": "클라우드 스토리지·IAM",
    }
    return fallback_map.get(attack_category, "확인 중")


def detect_verification_status(text: str) -> str:
    lower = (text or "").lower()
    if any(k in lower for k in (
        "개보위", "개인정보보호위원회", "과징금", "과태료", "kisa", "공식 발표", "공식 확인",
        "사과문", "공지", "신고", "confirms", "discloses", "sec filing", "cisa", "advisory", "official"
    )):
        return "공식 확인"
    if any(k in lower for k in (
        "다크웹", "해커 주장", "유출 사이트", "해커 포럼", "판매 글", "claims", "leak site", "dark web"
    )):
        return "해커 주장"
    return "언론 보도"


def detect_exposed_data(text: str) -> List[str]:
    lower = (text or "").lower()
    found: List[str] = []
    if any(k in lower for k in ("개인정보", "고객정보", "회원정보", "주민번호", "연락처", "pii", "personal", "customer")):
        found.append("PII")
    if any(k in lower for k in ("계정", "비밀번호", "패스워드", "토큰", "api 키", "credential", "password", "login")):
        found.append("Credentials")
    if any(k in lower for k in ("의료", "환자", "진료", "병원", "patient", "medical", "phi", "health")):
        found.append("PHI")
    if any(k in lower for k in ("금융", "카드", "계좌", "결제", "payment", "credit card", "bank")):
        found.append("PCI")
    if any(k in lower for k in ("소스코드", "기밀", "설계도", "기술", "source code", "internal", "intellectual")):
        found.append("IP")
    return found or ["PII"]


def detect_ttps(attack_category: str, cve_val: Optional[str]) -> List[str]:
    base_map = {
        "엣지·네트워크 장비 취약점": ["T1190", "T1133"],
        "웹·애플리케이션 취약점": ["T1190", "T1505.003"],
        "랜섬웨어·다중갈취": ["T1486", "T1041"],
        "자격증명 탈취·피싱": ["T1566", "T1078"],
        "공급망·서드파티 침해": ["T1195", "T1199"],
        "클라우드·권한 오구성": ["T1530", "T1078.004"],
    }
    ttps = list(base_map.get(attack_category, ["T1190"]))
    if cve_val and "T1190" not in ttps:
        ttps.insert(0, "T1190")
    return ttps[:4]


def extract_company_name(title: str, origin: str) -> str:
    # 말머리 태그([단독], [속보], (종합) 등) 제거
    cleaned = re.sub(r"^\s*(\[[^\]]+\]|\([^)]+\)|【[^】]+】)\s*", "", title or "").strip()
    cleaned = re.sub(r"\s*['\"‘’“”]\s*", " ", cleaned).strip()

    if origin == "KR":
        # 1) 국내 주요 기관/기업 접미사 패턴 매칭
        suffix_pat = re.compile(
            r"([가-힣A-Za-z0-9&·]{2,16}"
            r"(?:은행|증권|카드|보험|캐피탈|저축은행|병원|의료원|대학교|대학|전자|통신|텔레콤|모바일|"
            r"페이|커머스|마켓|그룹|물산|건설|항공|공항|공사|공단|시청|구청|도청|교육청|센터|재단|"
            r"협회|제약|바이오|솔루션|시스템|네트웍스|소프트|게임즈|백화점|마트|코리아|홀딩스|택배|로지스|연구원|진흥원))"
        )
        m = suffix_pat.search(cleaned)
        if m:
            return m.group(1).strip()

        # 2) 침해/유출 핵심어 앞의 주어 추출
        split_m = re.split(
            r"(?:에서|의|측|고객|회원|개인정보|정보유출|정보 유출|해킹|랜섬웨어|침해사고|침해|과징금|홈페이지|서버)",
            cleaned,
            maxsplit=1,
        )
        if split_m and split_m[0].strip():
            cand = split_m[0].strip(" ,·:;-")
            cand = re.sub(r"(?:은|는|이|가|도|에|을|를)$", "", cand).strip()
            if 2 <= len(cand) <= 24:
                return cand

        return cleaned[:24].strip() + ("…" if len(cleaned) > 24 else "")

    # GLOBAL: 침해 동사 앞의 조직/기업명 추출
    verb_split = re.split(
        r"\b(?:discloses|confirms|suffers|hit by|breached|hacked|warns|reports|says|data breach|ransomware|cyberattack)\b",
        cleaned,
        maxsplit=1,
        flags=re.IGNORECASE,
    )
    if verb_split and verb_split[0].strip():
        cand = verb_split[0].strip(" ,:;-")
        if 2 <= len(cand) <= 32:
            return cand

    return cleaned[:28].strip() + ("…" if len(cleaned) > 28 else "")


# ==============================================================================
# 4. SQLite 데이터베이스 저장소 계층
# ==============================================================================
class BreachDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._write_lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    dedup_key TEXT PRIMARY KEY,
                    id TEXT NOT NULL,
                    date TEXT NOT NULL,
                    published_at TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    country TEXT NOT NULL,
                    iso_num TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    company TEXT NOT NULL,
                    industry TEXT NOT NULL,
                    attack_category TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    cve TEXT,
                    verification TEXT NOT NULL,
                    dwell_days INTEGER DEFAULT 4,
                    tte_days INTEGER,
                    threat_actor TEXT,
                    ttps_json TEXT NOT NULL,
                    exposed_data_json TEXT NOT NULL,
                    kisa_alert INTEGER DEFAULT 0,
                    pipc_72h INTEGER DEFAULT 0,
                    regulator TEXT,
                    feed_source TEXT,
                    source_url TEXT,
                    summary TEXT,
                    timeline_json TEXT NOT NULL,
                    actions_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_published
                    ON incidents (published_at DESC);

                CREATE TABLE IF NOT EXISTS cves (
                    id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    title TEXT NOT NULL,
                    cvss REAL NOT NULL,
                    vector TEXT NOT NULL,
                    epss REAL NOT NULL,
                    cwe TEXT NOT NULL,
                    kev INTEGER DEFAULT 0,
                    poc INTEGER DEFAULT 0,
                    kev_due TEXT,
                    summary TEXT,
                    versions_json TEXT NOT NULL,
                    remediation_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS news (
                    id TEXT PRIMARY KEY,
                    origin TEXT NOT NULL,
                    source TEXT NOT NULL,
                    published_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT,
                    full_ko TEXT,
                    full_en TEXT,
                    impact TEXT,
                    cve TEXT,
                    checkpoints_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_news_published
                    ON news (published_at DESC);

                CREATE TABLE IF NOT EXISTS sync_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    llm_provider TEXT NOT NULL,
                    elapsed_seconds REAL NOT NULL,
                    incidents_added INTEGER DEFAULT 0,
                    news_added INTEGER DEFAULT 0,
                    feed_health_json TEXT NOT NULL,
                    error_message TEXT
                );
                """
            )

    def get_existing_news_ids(self) -> set[str]:
        with self._connect() as conn:
            return {r["id"] for r in conn.execute("SELECT id FROM news").fetchall()}

    def get_existing_cve_ids(self) -> set[str]:
        with self._connect() as conn:
            return {r["id"] for r in conn.execute("SELECT id FROM cves").fetchall()}

    def get_existing_incident_urls(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source_url FROM incidents WHERE source_url IS NOT NULL").fetchall()
            return {r["source_url"] for r in rows if r["source_url"]}

    def get_recent_news_rows(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM news ORDER BY published_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def is_empty(self) -> bool:
        with self._connect() as conn:
            inc_cnt = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            news_cnt = conn.execute("SELECT COUNT(*) FROM news").fetchone()[0]
            return inc_cnt == 0 and news_cnt == 0

    def bootstrap_from_json(self, json_path: Path) -> None:
        if not json_path.exists():
            return
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                return
            incidents = payload.get("incidents") or []
            cves_map = payload.get("cveDatabase") or {}
            news_items = payload.get("news") or []

            restored_incidents: List[Dict[str, Any]] = []
            for inc in incidents:
                if not isinstance(inc, dict) or not inc.get("company"):
                    continue
                date_str = str(inc.get("date") or datetime.now(KST).strftime("%Y-%m-%d"))
                dedup_key = inc.get("dedupKey") or f"{normalize_company_key(inc['company'])}:{date_str[:7]}"
                restored_incidents.append(
                    {
                        **inc,
                        "dedupKey": dedup_key,
                        "id": inc.get("id") or stable_id("INC", dedup_key),
                        "date": date_str,
                        "publishedAt": inc.get("publishedAt") or f"{date_str}T00:00:00+00:00",
                        "scope": inc.get("scope") or ("KR" if inc.get("country") == "대한민국" else "GLOBAL"),
                        "country": inc.get("country") or "미국",
                        "isoNum": inc.get("isoNum") or "840",
                        "lat": float(inc.get("lat", 38.90)),
                        "lon": float(inc.get("lon", -77.03)),
                        "industry": inc.get("industry") or "IT·클라우드",
                        "attackCategory": inc.get("attackCategory") or "웹·애플리케이션 취약점",
                        "vendor": inc.get("vendor") or "확인 중",
                        "verification": inc.get("verification") or "언론 보도",
                    }
                )

            if restored_incidents:
                self.upsert_incidents(restored_incidents)
            if isinstance(cves_map, dict) and cves_map:
                self.upsert_cves([c for c in cves_map.values() if isinstance(c, dict) and c.get("id")])
            if news_items:
                valid_news = [
                    {
                        **n,
                        "id": n.get("id") or stable_id("NEWS", n.get("url") or n.get("title", "")),
                        "publishedAt": n.get("publishedAt") or datetime.now(timezone.utc).isoformat(),
                        "origin": n.get("origin") or "GLOBAL",
                        "source": n.get("source") or "CTI",
                        "category": n.get("category") or "취약점·제로데이",
                        "severity": n.get("severity") or "HIGH",
                        "url": n.get("url") or "",
                        "title": n.get("title") or "",
                    }
                    for n in news_items
                    if isinstance(n, dict) and (n.get("url") or n.get("title"))
                ]
                self.upsert_news(valid_news)

            logger.info(
                "기존 JSON에서 SQLite DB 복원 완료 (사고 %d건, CVE %d건, 뉴스 %d건)",
                len(restored_incidents),
                len(cves_map),
                len(news_items),
            )
        except Exception as e:
            logger.warning("기존 JSON 복원 건너뜀 (%s): %s", json_path, e)

    def upsert_incidents(self, incoming: List[Dict[str, Any]]) -> int:
        if not incoming:
            return 0
        added = 0
        now_iso = datetime.now(KST).isoformat()

        with self._write_lock, self._connect() as conn:
            for item in incoming:
                key = item["dedupKey"]
                row = conn.execute("SELECT * FROM incidents WHERE dedup_key = ?", (key,)).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO incidents (
                            dedup_key, id, date, published_at, scope, country, iso_num, lat, lon,
                            company, industry, attack_category, vendor, cve, verification,
                            dwell_days, tte_days, threat_actor, ttps_json, exposed_data_json,
                            kisa_alert, pipc_72h, regulator, feed_source, source_url,
                            summary, timeline_json, actions_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            key, item["id"], item["date"], item["publishedAt"], item["scope"],
                            item["country"], item["isoNum"], item["lat"], item["lon"],
                            item["company"], item["industry"], item["attackCategory"],
                            item["vendor"], item.get("cve"), item["verification"],
                            item.get("dwellDays", 4), item.get("tteDays"), item.get("threatActor"),
                            json.dumps(item.get("ttps", []), ensure_ascii=False),
                            json.dumps(item.get("exposedData", []), ensure_ascii=False),
                            1 if item.get("kisaAlert") else 0,
                            1 if item.get("pipc72h") else 0,
                            item.get("regulator"), item.get("feedSource"), item.get("sourceUrl"),
                            item.get("summary"),
                            json.dumps(item.get("timeline", []), ensure_ascii=False),
                            json.dumps(item.get("actions", []), ensure_ascii=False),
                            now_iso,
                        ),
                    )
                    added += 1
                else:
                    cur_ver = row["verification"]
                    new_ver = item["verification"]
                    best_ver = (
                        new_ver
                        if VERIFICATION_PRIORITY.get(new_ver, 0) > VERIFICATION_PRIORITY.get(cur_ver, 0)
                        else cur_ver
                    )
                    best_cve = row["cve"] or item.get("cve")
                    best_tte = row["tte_days"] if row["tte_days"] is not None else item.get("tteDays")
                    best_vendor = (
                        item["vendor"]
                        if "확인 중" in (row["vendor"] or "") and "확인 중" not in (item["vendor"] or "")
                        else row["vendor"]
                    )
                    merged_ttps = list(dict.fromkeys(json.loads(row["ttps_json"]) + item.get("ttps", [])))[:6]
                    merged_exp = list(dict.fromkeys(json.loads(row["exposed_data_json"]) + item.get("exposedData", [])))[:5]
                    timeline = json.loads(row["timeline_json"])
                    note = f"{item['date']} [{item.get('feedSource', 'CTI')}] 후속 정보 병합"
                    if note not in timeline:
                        timeline.append(note)

                    conn.execute(
                        """
                        UPDATE incidents
                        SET verification = ?, cve = ?, tte_days = ?, vendor = ?,
                            ttps_json = ?, exposed_data_json = ?, timeline_json = ?, updated_at = ?
                        WHERE dedup_key = ?
                        """,
                        (
                            best_ver, best_cve, best_tte, best_vendor,
                            json.dumps(merged_ttps, ensure_ascii=False),
                            json.dumps(merged_exp, ensure_ascii=False),
                            json.dumps(timeline, ensure_ascii=False),
                            now_iso, key,
                        ),
                    )
        return added

    def upsert_cves(self, entries: List[Dict[str, Any]]) -> None:
        if not entries:
            return
        now_iso = datetime.now(KST).isoformat()
        with self._write_lock, self._connect() as conn:
            for c in entries:
                conn.execute(
                    """
                    INSERT INTO cves (
                        id, vendor, product, title, cvss, vector, epss, cwe,
                        kev, poc, kev_due, summary, versions_json, remediation_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        vendor = excluded.vendor,
                        product = excluded.product,
                        title = excluded.title,
                        cvss = excluded.cvss,
                        vector = excluded.vector,
                        epss = excluded.epss,
                        cwe = excluded.cwe,
                        kev = excluded.kev,
                        poc = excluded.poc,
                        kev_due = excluded.kev_due,
                        summary = excluded.summary,
                        versions_json = excluded.versions_json,
                        remediation_json = excluded.remediation_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        c["id"], c["vendor"], c["product"], c["title"], float(c["cvss"]),
                        c["vector"], float(c["epss"]), c["cwe"],
                        1 if c.get("kev") else 0, 1 if c.get("poc") else 0,
                        c.get("kevDue", "해당 없음"), c.get("summary", ""),
                        json.dumps(c.get("versions", []), ensure_ascii=False),
                        json.dumps(c.get("remediation", []), ensure_ascii=False),
                        now_iso,
                    ),
                )

    def update_cve_epss_only(self, epss_map: Dict[str, float]) -> None:
        if not epss_map:
            return
        now_iso = datetime.now(KST).isoformat()
        with self._write_lock, self._connect() as conn:
            for cid, score in epss_map.items():
                conn.execute(
                    "UPDATE cves SET epss = ?, updated_at = ? WHERE id = ?",
                    (float(score), now_iso, cid),
                )

    def upsert_news(self, items: List[Dict[str, Any]]) -> int:
        if not items:
            return 0
        added = 0
        now_iso = datetime.now(KST).isoformat()
        with self._write_lock, self._connect() as conn:
            for n in items:
                exists = conn.execute("SELECT 1 FROM news WHERE id = ?", (n["id"],)).fetchone()
                if exists is None:
                    added += 1
                conn.execute(
                    """
                    INSERT INTO news (
                        id, origin, source, published_at, category, severity, url,
                        title, summary, full_ko, full_en, impact, cve, checkpoints_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title = excluded.title,
                        summary = excluded.summary,
                        full_ko = excluded.full_ko,
                        full_en = excluded.full_en,
                        impact = excluded.impact,
                        cve = excluded.cve,
                        checkpoints_json = excluded.checkpoints_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        n["id"], n["origin"], n["source"], n["publishedAt"], n["category"],
                        n["severity"], n["url"], n["title"], n.get("summary", ""),
                        n.get("fullKo", ""), n.get("fullEn"), n.get("impact", ""),
                        n.get("cve"), json.dumps(n.get("checkpoints", []), ensure_ascii=False),
                        now_iso,
                    ),
                )
        return added

    def record_sync_run(
        self,
        started_at: str,
        finished_at: str,
        trigger_type: str,
        status: str,
        llm_provider: str,
        elapsed_seconds: float,
        incidents_added: int,
        news_added: int,
        feed_health: List[Dict[str, Any]],
        error_message: Optional[str] = None,
    ) -> None:
        with self._write_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_runs (
                    started_at, finished_at, trigger_type, status, llm_provider,
                    elapsed_seconds, incidents_added, news_added, feed_health_json, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    started_at, finished_at, trigger_type, status, llm_provider,
                    elapsed_seconds, incidents_added, news_added,
                    json.dumps(feed_health, ensure_ascii=False), error_message,
                ),
            )

    def get_all_referenced_cves(self) -> set[str]:
        with self._connect() as conn:
            inc_cves = conn.execute("SELECT DISTINCT cve FROM incidents WHERE cve IS NOT NULL").fetchall()
            news_cves = conn.execute("SELECT DISTINCT cve FROM news WHERE cve IS NOT NULL").fetchall()
            return {r["cve"].upper() for r in inc_cves if r["cve"]} | {
                r["cve"].upper() for r in news_cves if r["cve"]
            }

    def checkpoint(self) -> None:
        with self._write_lock, self._connect() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    def export_payload(self, max_incidents: int = 250, max_news: int = 200) -> Dict[str, Any]:
        with self._connect() as conn:
            inc_rows = conn.execute(
                "SELECT * FROM incidents ORDER BY published_at DESC LIMIT ?", (max_incidents,)
            ).fetchall()
            cve_rows = conn.execute("SELECT * FROM cves ORDER BY cvss DESC, epss DESC").fetchall()
            news_rows = conn.execute(
                "SELECT * FROM news ORDER BY published_at DESC LIMIT ?", (max_news,)
            ).fetchall()
            sync_rows = conn.execute(
                "SELECT * FROM sync_runs ORDER BY id DESC LIMIT 10"
            ).fetchall()

        incidents: List[Dict[str, Any]] = []
        for r in inc_rows:
            pub_dt = parse_rfc_date(r["published_at"])
            incidents.append(
                {
                    "id": r["id"],
                    "dedupKey": r["dedup_key"],
                    "date": r["date"],
                    "publishedAt": r["published_at"],
                    "hoursAgo": compute_hours_ago(pub_dt),
                    "scope": r["scope"],
                    "country": r["country"],
                    "isoNum": r["iso_num"],
                    "lat": r["lat"],
                    "lon": r["lon"],
                    "company": r["company"],
                    "industry": r["industry"],
                    "attackCategory": r["attack_category"],
                    "vendor": r["vendor"],
                    "cve": r["cve"],
                    "verification": r["verification"],
                    "dwellDays": r["dwell_days"],
                    "tteDays": r["tte_days"],
                    "threatActor": r["threat_actor"],
                    "ttps": json.loads(r["ttps_json"]),
                    "exposedData": json.loads(r["exposed_data_json"]),
                    "kisaAlert": bool(r["kisa_alert"]),
                    "pipc72h": bool(r["pipc_72h"]),
                    "regulator": r["regulator"],
                    "feedSource": r["feed_source"],
                    "sourceUrl": r["source_url"],
                    "summary": r["summary"],
                    "timeline": json.loads(r["timeline_json"]),
                    "actions": json.loads(r["actions_json"]),
                }
            )

        cve_db: Dict[str, Dict[str, Any]] = {}
        for r in cve_rows:
            cve_db[r["id"]] = {
                "id": r["id"],
                "vendor": r["vendor"],
                "product": r["product"],
                "title": r["title"],
                "cvss": r["cvss"],
                "vector": r["vector"],
                "epss": r["epss"],
                "cwe": r["cwe"],
                "kev": bool(r["kev"]),
                "poc": bool(r["poc"]),
                "kevDue": r["kev_due"],
                "summary": r["summary"],
                "versions": json.loads(r["versions_json"]),
                "remediation": json.loads(r["remediation_json"]),
            }

        news_list: List[Dict[str, Any]] = []
        for r in news_rows:
            pub_dt = parse_rfc_date(r["published_at"])
            news_list.append(
                {
                    "id": r["id"],
                    "origin": r["origin"],
                    "source": r["source"],
                    "publishedAt": r["published_at"],
                    "timeAgo": format_relative_time_ko(pub_dt),
                    "category": r["category"],
                    "severity": r["severity"],
                    "url": r["url"],
                    "title": r["title"],
                    "summary": r["summary"],
                    "fullKo": r["full_ko"],
                    "fullEn": r["full_en"],
                    "impact": r["impact"],
                    "cve": r["cve"],
                    "checkpoints": json.loads(r["checkpoints_json"]),
                }
            )

        sync_history = [
            {
                "id": r["id"],
                "startedAt": r["started_at"],
                "finishedAt": r["finished_at"],
                "triggerType": r["trigger_type"],
                "status": r["status"],
                "llmProvider": r["llm_provider"],
                "elapsedSeconds": r["elapsed_seconds"],
                "incidentsAdded": r["incidents_added"],
                "newsAdded": r["news_added"],
                "error": r["error_message"],
            }
            for r in sync_rows
        ]

        latest_sync = sync_rows[0] if sync_rows else None
        feed_health = json.loads(latest_sync["feed_health_json"]) if latest_sync else []
        incidents_24h = sum(1 for i in incidents if i["hoursAgo"] <= 24)

        return {
            "meta": {
                "version": "4.7",
                "storage": "sqlite",
                "dbPath": str(self.db_path),
                "generatedAt": latest_sync["finished_at"] if latest_sync else None,
                "llmProvider": latest_sync["llm_provider"] if latest_sync else "none",
                "elapsedSeconds": latest_sync["elapsed_seconds"] if latest_sync else 0,
                "counts": {
                    "incidentsTotal": len(incidents),
                    "incidentsLast24h": incidents_24h,
                    "incidentsKR": sum(1 for i in incidents if i["scope"] == "KR"),
                    "cvesTotal": len(cve_db),
                    "newsTotal": len(news_list),
                },
                "feedHealth": feed_health,
                "syncHistory": sync_history,
            },
            "incidents": incidents,
            "cveDatabase": cve_db,
            "news": news_list,
        }


# ==============================================================================
# 5. 위협 피드 수집기 & LLM/규칙 기반 정형화 엔진
# ==============================================================================
class ThreatFeedCollector:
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
        raw, status, ms = http_request(FEED_URLS["cisa_kev"])
        if not raw or status != 200:
            self._record_health("CISA KEV", False, ms, 0)
            return {}
        try:
            vulns = json.loads(raw.decode("utf-8")).get("vulnerabilities", [])
            kev_map = {
                (v.get("cveID") or "").upper(): v
                for v in vulns
                if v.get("cveID")
            }
            self._record_health("CISA KEV", True, ms, len(kev_map))
            return kev_map
        except Exception as e:
            logger.error("CISA KEV 파싱 실패: %s", e)
            self._record_health("CISA KEV", False, ms, 0)
            return {}

    def fetch_epss_scores(self, cve_ids: List[str]) -> Dict[str, float]:
        unique_cves = sorted({c.upper() for c in cve_ids if c})
        if not unique_cves:
            self._record_health("FIRST EPSS", True, 0, 0)
            return {}
        epss_map: Dict[str, float] = {}
        total_ms = 0.0
        for i in range(0, len(unique_cves), 25):
            chunk = unique_cves[i : i + 25]
            url = f"{FEED_URLS['epss_api']}?{urllib.parse.urlencode({'cve': ','.join(chunk)})}"
            raw, status, ms = http_request(url)
            total_ms += ms
            if raw and status == 200:
                try:
                    for row in json.loads(raw.decode("utf-8")).get("data", []):
                        cid = (row.get("cve") or "").upper()
                        if cid:
                            epss_map[cid] = round(float(row.get("epss", 0.0)) * 100.0, 1)
                except Exception as e:
                    logger.warning("EPSS 파싱 오류: %s", e)
        self._record_health("FIRST EPSS", bool(epss_map), total_ms, len(epss_map))
        return epss_map

    def fetch_nvd_detail(self, cve_id: str) -> Dict[str, Any]:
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
            desc = next(
                (d.get("value", "") for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
            metrics = cve_obj.get("metrics", {})
            cvss_score = 7.5
            cvss_vector = "CVSS:3.1/N/A"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    cvss_data = metrics[key][0].get("cvssData", {})
                    cvss_score = float(cvss_data.get("baseScore", 7.5))
                    cvss_vector = cvss_data.get("vectorString", cvss_vector)
                    break
            cwe_id = "CWE-Unknown"
            for w in cve_obj.get("weaknesses", []):
                for wd in w.get("description", []):
                    val = wd.get("value", "")
                    if val.startswith("CWE-"):
                        cwe_id = val
                        break
            return {
                "description": desc,
                "cvss": round(cvss_score, 1),
                "vector": cvss_vector,
                "cwe": cwe_id,
            }
        except Exception as e:
            logger.warning("NVD 상세 파싱 실패 (%s): %s", cve_id, e)
            return {}

    def fetch_ransomware_victims(self, limit: int = 12) -> List[Dict[str, Any]]:
        raw, status, ms = http_request(FEED_URLS["ransomware_live"])
        if not raw or status != 200:
            self._record_health("Ransomware.live", False, ms, 0)
            return []
        try:
            items = json.loads(raw.decode("utf-8"))
            if not isinstance(items, list):
                items = items.get("data", []) if isinstance(items, dict) else []
            sliced = items[:limit]
            self._record_health("Ransomware.live", True, ms, len(sliced))
            return sliced
        except Exception as e:
            logger.error("Ransomware.live 파싱 실패: %s", e)
            self._record_health("Ransomware.live", False, ms, 0)
            return []

    def fetch_all_rss(self, per_source_limit: int = 15) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []
        seen_urls: set[str] = set()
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
                root = ET.fromstring(decode_xml_bytes(raw))
                items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
                for node in items[:per_source_limit]:
                    raw_title = clean_html_text(
                        node.findtext("title") or node.findtext("{http://www.w3.org/2005/Atom}title")
                    )
                    title, real_source = split_google_news_title(raw_title, src["name"])
                    atom_link = node.find("{http://www.w3.org/2005/Atom}link")
                    link = (
                        node.findtext("link")
                        or (atom_link.attrib.get("href") if atom_link is not None else "")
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
                        or node.findtext("{http://purl.org/dc/elements/1.1/}date")
                    )
                    if title and link:
                        entries.append(
                            {
                                "origin": src["origin"],
                                "source": real_source,
                                "title": title,
                                "url": link,
                                "rawSummary": desc[:1600],
                                "publishedAt": parse_rfc_date(pub_raw),
                            }
                        )
            except Exception as e:
                logger.warning("RSS 파싱 실패 (%s): %s", src["name"], e)
            return src, entries, ms

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for src, entries, ms in ex.map(_fetch_one, RSS_SOURCES):
                unique_entries = []
                for entry in entries:
                    if entry["url"] not in seen_urls:
                        seen_urls.add(entry["url"])
                        unique_entries.append(entry)
                collected.extend(unique_entries)
                if src["origin"] == "KR":
                    kr_count += len(unique_entries)
                    kr_ms = max(kr_ms, ms)
                else:
                    global_count += len(unique_entries)
                    global_ms = max(global_ms, ms)

        self._record_health("국내 보안 RSS", kr_count > 0, kr_ms, kr_count)
        self._record_health("해외 보안 RSS", global_count > 0, global_ms, global_count)
        collected.sort(key=lambda x: x["publishedAt"], reverse=True)
        return collected


class ThreatLLMEnricher:
    def __init__(self) -> None:
        self.gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        if self.gemini_key:
            self.provider = "gemini"
        elif self.openai_key:
            self.provider = "openai"
        else:
            self.provider = "heuristic"

    def _call_llm_json(self, system_prompt: str, user_prompt: str) -> Optional[Dict[str, Any]]:
        if self.provider == "gemini":
            endpoint = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"gemini-2.5-flash:generateContent?key={urllib.parse.quote(self.gemini_key)}"
            )
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.15, "responseMimeType": "application/json"},
            }
            raw, status, _ = http_request(endpoint, method="POST", json_body=payload, timeout=30)
            if raw and status == 200:
                try:
                    return json.loads(json.loads(raw.decode("utf-8"))["candidates"][0]["content"]["parts"][0]["text"])
                except Exception as e:
                    logger.warning("Gemini JSON 파싱 실패: %s", e)
            return None

        if self.provider == "openai":
            raw, status, _ = http_request(
                "https://api.openai.com/v1/chat/completions",
                method="POST",
                headers={"Authorization": f"Bearer {self.openai_key}"},
                json_body={
                    "model": "gpt-4o-mini",
                    "temperature": 0.15,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=30,
            )
            if raw and status == 200:
                try:
                    return json.loads(json.loads(raw.decode("utf-8"))["choices"][0]["message"]["content"])
                except Exception as e:
                    logger.warning("OpenAI JSON 파싱 실패: %s", e)
            return None

        return None

    def enrich_news_article(self, article: Dict[str, Any]) -> Dict[str, Any]:
        is_global = article["origin"] == "GLOBAL"
        if self.provider in ("gemini", "openai"):
            system_prompt = (
                "당신은 사이버보안 위협 인텔리전스(CTI) 분석가입니다. "
                "제공된 기사를 분석해 지정된 JSON 형식으로만 응답하고 해외 기사는 자연스러운 한국어로 번역하세요. "
                "특정 기업·기관·서비스의 해킹, 개인정보 유출, 랜섬웨어, 과징금, 취약점 침해사고라면 반드시 is_company_incident를 true로 설정하고 "
                "6대 attackCategory 중 실제 공격 원인과 가장 정확한 항목을 고르세요."
            )
            user_prompt = json.dumps(
                {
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
                        "summary_ko": "핵심 2~3문장 한국어 요약",
                        "full_ko": "원문 내용을 충실히 반영한 한국어 전문",
                        "news_category": "allowed_news_categories 중 1개",
                        "severity": "CRITICAL | HIGH | MEDIUM",
                        "impact": "주요 영향 범위 1줄 요약",
                        "cve": "대표 CVE-YYYY-NNNNN 또는 null",
                        "is_company_incident": "특정 기업/기관의 실제 침해사고면 true",
                        "incident": {
                            "company": "피해 기업 또는 기관명 (없으면 null)",
                            "country_iso2": "2자리 국가코드 (국내 사고면 KR)",
                            "industry": "allowed_industries 중 1개",
                            "attackCategory": "allowed_attack_categories 중 1개",
                            "vendor": "악용 벤더/제품명",
                            "threatActor": "공격 그룹명 또는 미상",
                            "ttps": ["T1190"],
                            "exposedData": ["PII"],
                            "verification": "공식 확인 | 언론 보도 | 해커 주장",
                        },
                    },
                },
                ensure_ascii=False,
            )
            res = self._call_llm_json(system_prompt, user_prompt)
            if isinstance(res, dict):
                return self._format_llm_result(article, res, is_global)

        return self._heuristic_enrich(article, is_global)

    def _format_llm_result(
        self, article: Dict[str, Any], llm_res: Dict[str, Any], is_global: bool
    ) -> Dict[str, Any]:
        pub_dt: datetime = article["publishedAt"]
        cve_val = llm_res.get("cve")
        if cve_val and not CVE_REGEX.match(str(cve_val)):
            found = CVE_REGEX.findall(f"{article['title']} {article['rawSummary']}")
            cve_val = found[0].upper() if found else None

        news_item = {
            "id": stable_id("NEWS", article["url"]),
            "origin": article["origin"],
            "source": article["source"],
            "publishedAt": pub_dt.isoformat(),
            "category": llm_res.get("news_category") or "취약점·제로데이",
            "severity": llm_res.get("severity") if llm_res.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") else "HIGH",
            "url": article["url"],
            "title": llm_res.get("title_ko") or article["title"],
            "summary": llm_res.get("summary_ko") or article["rawSummary"][:260],
            "fullKo": llm_res.get("full_ko") or llm_res.get("summary_ko") or article["rawSummary"],
            "fullEn": article["rawSummary"] if is_global else None,
            "impact": llm_res.get("impact") or "글로벌 및 국내 기업 보안 자산",
            "cve": cve_val,
            "checkpoints": [],
        }

        incident_obj = None
        if llm_res.get("is_company_incident") and isinstance(llm_res.get("incident"), dict):
            inc_raw = llm_res["incident"]
            company = (inc_raw.get("company") or "").strip()
            if company and company.lower() not in ("null", "none", "unknown", "미상"):
                iso2 = (inc_raw.get("country_iso2") or detect_country_iso2(article["origin"], article["title"], article["rawSummary"])).upper()
                incident_obj = build_incident_record(
                    company=company,
                    country_iso2=iso2,
                    pub_dt=pub_dt,
                    industry=inc_raw.get("industry") or map_industry_keyword(f"{article['title']} {article['rawSummary']}"),
                    attack_category=inc_raw.get("attackCategory") or classify_attack_category(article["title"], article["rawSummary"], cve_val),
                    vendor=inc_raw.get("vendor") or detect_vendor_from_text(f"{article['title']} {article['rawSummary']}", "웹·애플리케이션 취약점"),
                    cve=cve_val,
                    verification=inc_raw.get("verification") or detect_verification_status(f"{article['title']} {article['rawSummary']}"),
                    threat_actor=inc_raw.get("threatActor") or "미상",
                    ttps=inc_raw.get("ttps") or ["T1190"],
                    exposed_data=inc_raw.get("exposedData") or ["PII"],
                    summary=news_item["summary"],
                    actions=[],
                    feed_source=article["source"],
                    source_url=article["url"],
                )
        elif is_breach_incident_article(article["title"], article["rawSummary"], article["origin"]):
            incident_obj = extract_incident_heuristic(
                title=news_item["title"],
                body=article["rawSummary"],
                origin=article["origin"],
                source=article["source"],
                url=article["url"],
                pub_dt=pub_dt,
                summary=news_item["summary"],
                cve_val=cve_val,
            )

        return {"news": news_item, "incident": incident_obj}

    def _heuristic_enrich(self, article: Dict[str, Any], is_global: bool) -> Dict[str, Any]:
        pub_dt: datetime = article["publishedAt"]
        combined = f"{article['title']} {article['rawSummary']}"
        lower = combined.lower()
        cves = CVE_REGEX.findall(combined)
        cve_val = cves[0].upper() if cves else None

        if any(k in lower for k in ("ransomware", "랜섬웨어", "lockbit", "akira", "ransomhub", "cl0p", "extortion")):
            news_cat, severity = "랜섬웨어", "CRITICAL"
        elif cve_val or any(k in lower for k in ("zero-day", "제로데이", "취약점", "vulnerability", "rce", "exploit", "kev")):
            news_cat = "취약점·제로데이"
            severity = "CRITICAL" if ("zero-day" in lower or "제로데이" in lower or "rce" in lower) else "HIGH"
        elif any(k in lower for k in ("breach", "leak", "유출", "개인정보", "exposed", "과징금")):
            news_cat, severity = "개인정보 유출", "HIGH"
        else:
            news_cat, severity = "공급망·계정탈취", "HIGH"

        summary_text = article["rawSummary"][:260] + ("..." if len(article["rawSummary"]) > 260 else "")
        if not summary_text or summary_text == article["title"]:
            summary_text = article["title"]

        incident_obj = None
        if is_breach_incident_article(article["title"], article["rawSummary"], article["origin"]):
            incident_obj = extract_incident_heuristic(
                title=article["title"],
                body=article["rawSummary"],
                origin=article["origin"],
                source=article["source"],
                url=article["url"],
                pub_dt=pub_dt,
                summary=summary_text,
                cve_val=cve_val,
            )

        return {
            "news": {
                "id": stable_id("NEWS", article["url"]),
                "origin": article["origin"],
                "source": article["source"],
                "publishedAt": pub_dt.isoformat(),
                "category": news_cat,
                "severity": severity,
                "url": article["url"],
                "title": article["title"],
                "summary": summary_text,
                "fullKo": summary_text if not is_global else f"[원문 요약 · GEMINI_API_KEY 설정 시 자동 한글 번역 지원] {summary_text}",
                "fullEn": article["rawSummary"] if is_global else None,
                "impact": f"{cve_val} 연관 자산" if cve_val else f"{news_cat} 대응 대상 자산",
                "cve": cve_val,
                "checkpoints": [],
            },
            "incident": incident_obj,
        }


def extract_incident_heuristic(
    title: str,
    body: str,
    origin: str,
    source: str,
    url: str,
    pub_dt: datetime,
    summary: str,
    cve_val: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """LLM 없이도 국내/해외 침해사고 뉴스에서 실제 사고 레코드를 정확히 추출."""
    combined = f"{title} {body}"
    if not cve_val:
        cves = CVE_REGEX.findall(combined)
        cve_val = cves[0].upper() if cves else None

    company = extract_company_name(title, origin)
    if not company or len(company) < 2:
        return None

    iso2 = detect_country_iso2(origin, title, body)
    attack_cat = classify_attack_category(title, body, cve_val)
    industry = map_industry_keyword(combined)
    vendor = detect_vendor_from_text(combined, attack_cat)
    verification = detect_verification_status(combined)
    exposed_data = detect_exposed_data(combined)
    ttps = detect_ttps(attack_cat, cve_val)

    return build_incident_record(
        company=company,
        country_iso2=iso2,
        pub_dt=pub_dt,
        industry=industry,
        attack_category=attack_cat,
        vendor=vendor,
        cve=cve_val,
        verification=verification,
        threat_actor="미상",
        ttps=ttps,
        exposed_data=exposed_data,
        summary=summary or title,
        actions=[],
        feed_source=source,
        source_url=url,
    )


# ==============================================================================
# 6. 레코드 정규화 빌더
# ==============================================================================
def map_industry_keyword(raw_sector: str) -> str:
    s = (raw_sector or "").lower()
    if any(k in s for k in ("finan", "bank", "insur", "pay", "금융", "증권", "은행", "카드", "보험", "캐피탈", "저축은행", "가상자산", "거래소")):
        return "금융"
    if any(k in s for k in ("manuf", "semi", "auto", "industr", "chem", "제조", "반도체", "자동차", "전자", "중공업", "건설", "조선")):
        return "제조·반도체"
    if any(k in s for k in ("health", "medic", "hosp", "pharma", "bio", "의료", "병원", "의원", "약국", "바이오", "제약")):
        return "의료·바이오"
    if any(k in s for k in ("retail", "comm", "shop", "food", "유통", "이커머스", "쇼핑", "마켓", "백화점", "마트", "프랜차이즈", "배달")):
        return "유통·이커머스"
    if any(k in s for k in ("telco", "telecom", "energy", "util", "power", "통신", "텔레콤", "인프라", "에너지", "전력", "가스", "공공", "시청", "구청", "대학", "교육")):
        return "통신·인프라"
    if any(k in s for k in ("logist", "transp", "air", "ship", "freight", "물류", "항공", "공항", "해운", "택배", "운송")):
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
    iso2 = (country_iso2 or "US").upper()
    country_ko, iso_num, lat, lon, regulator = COUNTRY_GEO_MAP.get(
        iso2, ("미국", "840", 38.90, -77.03, "Global CTI")
    )
    scope = "KR" if iso2 == "KR" else "GLOBAL"
    norm_industry = industry if industry in INDUSTRIES else map_industry_keyword(industry)
    norm_attack = attack_category if attack_category in ATTACK_CATEGORIES else "웹·애플리케이션 취약점"
    norm_verify = verification if verification in VERIFICATION_PRIORITY else "언론 보도"

    date_str = pub_dt.astimezone(KST).strftime("%Y-%m-%d")
    dedup_seed = f"{normalize_company_key(company)}:{date_str[:7]}"

    return {
        "id": stable_id("INC", dedup_seed),
        "dedupKey": dedup_seed,
        "date": date_str,
        "publishedAt": pub_dt.isoformat(),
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
            f"{date_str} [{feed_source}] 침해사고 최초 수집",
            f"{date_str} SQLite DB 저장 및 자동 분류 ({norm_attack})",
        ],
        "actions": actions[:3],
    }


def convert_ransomware_victim(victim: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    company = (victim.get("victim") or victim.get("post_title") or "").strip()
    if not company:
        return None
    group_name = (victim.get("group") or victim.get("group_name") or "Unknown Ransomware").strip()
    country_iso2 = (victim.get("country") or victim.get("country_code") or "US").strip().upper()
    if len(country_iso2) != 2:
        country_iso2 = "US"
    activity = victim.get("activity") or victim.get("sector") or ""
    pub_dt = parse_rfc_date(victim.get("discovered") or victim.get("published"))
    desc = clean_html_text(victim.get("description") or "")
    url = victim.get("permalink") or victim.get("post_url") or "https://www.ransomware.live/"
    cves = CVE_REGEX.findall(desc)
    cve_val = cves[0].upper() if cves else None

    summary = (
        f"{group_name} 랜섬웨어 유출 사이트에 게시된 피해 기업입니다. "
        + (desc[:180] if desc else "구체적인 침투 경로와 유출 규모는 추가 확인이 필요합니다.")
    )
    return build_incident_record(
        company=company,
        country_iso2=country_iso2,
        pub_dt=pub_dt,
        industry=map_industry_keyword(activity),
        attack_category="랜섬웨어·다중갈취",
        vendor="랜섬웨어 침투 (확인 중)",
        cve=cve_val,
        verification="해커 주장",
        threat_actor=group_name,
        ttps=["T1486", "T1041", "T1190"] if cve_val else ["T1486", "T1041"],
        exposed_data=["PII", "IP"],
        summary=summary,
        actions=[],
        feed_source="Ransomware.live",
        source_url=url,
    )


def build_cve_entry(
    cve_id: str,
    kev_map: Dict[str, Dict[str, Any]],
    epss_map: Dict[str, float],
    nvd_detail: Dict[str, Any],
) -> Dict[str, Any]:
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
        or "NVD 및 제조사 공식 보안 권고문을 통해 상세 영향도를 확인하세요."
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
                "patched": "최신 공식 보안 패치 버전",
            }
        ],
        "remediation": [],
    }


# ==============================================================================
# 7. 수집 조율기 (동시 실행 방지 + 스케줄러 + 수동 트리거 + 기존 뉴스 소급 추출)
# ==============================================================================
class CollectionCoordinator:
    def __init__(
        self,
        db: BreachDatabase,
        output_json_path: Path,
        interval_minutes: int = 15,
        max_news: int = 30,
        max_ransom: int = 12,
        max_nvd: int = 4,
    ) -> None:
        self.db = db
        self.output_json_path = output_json_path
        self.interval_minutes = max(5, interval_minutes)
        self.max_news = max_news
        self.max_ransom = max_ransom
        self.max_nvd = max_nvd

        self._run_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self.is_running = False
        self.current_step = "대기 중"
        self.last_finished_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.next_run_at: Optional[str] = None
        self._stop_event = threading.Event()

    def _set_status(self, **kwargs: Any) -> None:
        with self._state_lock:
            for k, v in kwargs.items():
                setattr(self, k, v)

    def get_status(self) -> Dict[str, Any]:
        with self._state_lock:
            return {
                "serverMode": True,
                "isRunning": self.is_running,
                "currentStep": self.current_step,
                "intervalMinutes": self.interval_minutes,
                "lastFinishedAt": self.last_finished_at,
                "nextRunAt": self.next_run_at,
                "lastError": self.last_error,
                "dbPath": str(self.db.db_path),
            }

    def trigger_async(self, trigger_type: str = "manual") -> Tuple[bool, Dict[str, Any]]:
        with self._state_lock:
            if self.is_running:
                return False, self.get_status()
            self.is_running = True
            self.current_step = "수집 파이프라인 시작 중..."
            self.last_error = None

        t = threading.Thread(target=self._run_locked, args=(trigger_type,), daemon=True)
        t.start()
        return True, self.get_status()

    def run_sync(self, trigger_type: str = "cli", dry_run: bool = False) -> Dict[str, Any]:
        with self._state_lock:
            self.is_running = True
            self.current_step = "수집 파이프라인 시작 중..."
            self.last_error = None
        return self._run_locked(trigger_type, dry_run=dry_run)

    def _run_locked(self, trigger_type: str, dry_run: bool = False) -> Dict[str, Any]:
        with self._run_lock:
            started_at = datetime.now(KST).isoformat()
            start_ts = time.perf_counter()
            collector = ThreatFeedCollector(nvd_api_key=os.getenv("NVD_API_KEY"))
            enricher = ThreatLLMEnricher()

            try:
                if self.db.is_empty() and self.output_json_path.exists():
                    self._set_status(current_step="기존 JSON 데이터에서 SQLite DB 복원 중...")
                    self.db.bootstrap_from_json(self.output_json_path)

                self._set_status(current_step="CISA KEV 및 랜섬웨어 피드 수집 중...")
                kev_map = collector.fetch_cisa_kev()
                raw_ransom = collector.fetch_ransomware_victims(limit=self.max_ransom)

                self._set_status(current_step="국내·해외 보안 뉴스 RSS 수집 중...")
                raw_rss = collector.fetch_all_rss(per_source_limit=15)

                new_incidents: List[Dict[str, Any]] = []
                for v in raw_ransom:
                    inc = convert_ransomware_victim(v)
                    if inc:
                        new_incidents.append(inc)

                self._set_status(current_step=f"신규 기사 침해사고 추출 및 분류 중 ({enricher.provider})...")
                existing_news_ids = self.db.get_existing_news_ids()
                unseen_all = [
                    art for art in raw_rss if stable_id("NEWS", art["url"]) not in existing_news_ids
                ]
                # 국내(KR)와 해외(GLOBAL) 뉴스가 균형 있게 처리되도록 우선 배분
                kr_unseen = [a for a in unseen_all if a["origin"] == "KR"]
                gl_unseen = [a for a in unseen_all if a["origin"] != "KR"]
                half = max(1, self.max_news // 2)
                selected_rss = kr_unseen[:half] + gl_unseen[: self.max_news - len(kr_unseen[:half])]
                if len(selected_rss) < self.max_news:
                    rem = self.max_news - len(selected_rss)
                    selected_rss += kr_unseen[half : half + rem]

                new_news: List[Dict[str, Any]] = []
                for art in selected_rss:
                    enriched = enricher.enrich_news_article(art)
                    new_news.append(enriched["news"])
                    if enriched["incident"]:
                        new_incidents.append(enriched["incident"])

                # 이미 DB에 저장된 최근 국내/해외 뉴스 중 침해사고로 미추출된 기사도 소급 반영
                existing_inc_urls = self.db.get_existing_incident_urls()
                for row in self.db.get_recent_news_rows(limit=80):
                    url = row.get("url") or ""
                    if not url or url in existing_inc_urls:
                        continue
                    title = row.get("title") or ""
                    body = row.get("full_ko") or row.get("summary") or ""
                    origin = row.get("origin") or "GLOBAL"
                    if is_breach_incident_article(title, body, origin):
                        backfilled = extract_incident_heuristic(
                            title=title,
                            body=body,
                            origin=origin,
                            source=row.get("source") or "CTI",
                            url=url,
                            pub_dt=parse_rfc_date(row.get("published_at")),
                            summary=row.get("summary") or title,
                            cve_val=row.get("cve"),
                        )
                        if backfilled:
                            new_incidents.append(backfilled)

                incidents_added = 0
                news_added = 0
                if not dry_run:
                    self._set_status(current_step="SQLite DB 저장 및 중복 병합 중...")
                    incidents_added = self.db.upsert_incidents(new_incidents)
                    news_added = self.db.upsert_news(new_news)

                    self._set_status(current_step="CVE EPSS/NVD 상세 정보 보강 중...")
                    discovered_cves = self.db.get_all_referenced_cves()
                    recent_kevs = sorted(
                        kev_map.values(), key=lambda x: x.get("dateAdded", ""), reverse=True
                    )[:8]
                    for rk in recent_kevs:
                        if rk.get("cveID"):
                            discovered_cves.add(rk["cveID"].upper())

                    epss_map = collector.fetch_epss_scores(list(discovered_cves))
                    existing_cves = self.db.get_existing_cve_ids()

                    self.db.update_cve_epss_only(
                        {cid: sc for cid, sc in epss_map.items() if cid in existing_cves}
                    )

                    new_cve_entries: List[Dict[str, Any]] = []
                    nvd_checked = 0
                    for cid in sorted(discovered_cves - existing_cves):
                        nvd_detail: Dict[str, Any] = {}
                        if nvd_checked < self.max_nvd:
                            nvd_detail = collector.fetch_nvd_detail(cid)
                            nvd_checked += 1
                            if not collector.nvd_api_key:
                                time.sleep(1.5)
                        new_cve_entries.append(build_cve_entry(cid, kev_map, epss_map, nvd_detail))
                    self.db.upsert_cves(new_cve_entries)

                finished_at = datetime.now(KST).isoformat()
                elapsed = round(time.perf_counter() - start_ts, 2)

                if not dry_run:
                    self.db.record_sync_run(
                        started_at=started_at,
                        finished_at=finished_at,
                        trigger_type=trigger_type,
                        status="SUCCESS",
                        llm_provider=enricher.provider,
                        elapsed_seconds=elapsed,
                        incidents_added=incidents_added,
                        news_added=news_added,
                        feed_health=collector.health_metrics,
                    )
                    payload = self.db.export_payload()
                    self.db.checkpoint()
                    self.output_json_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.output_json_path.open("w", encoding="utf-8") as f:
                        json.dump(payload, f, ensure_ascii=False, indent=2)
                else:
                    payload = self.db.export_payload()

                logger.info(
                    "[%s] 수집 완료 -> 신규 사고 +%d건 (국내 총 %d건), 신규 뉴스 +%d건 (%.2f초) | generatedAt=%s",
                    trigger_type.upper(),
                    incidents_added,
                    payload["meta"]["counts"]["incidentsKR"],
                    news_added,
                    elapsed,
                    finished_at,
                )
                self._set_status(
                    is_running=False,
                    current_step="대기 중",
                    last_finished_at=finished_at,
                    last_error=None,
                )
                return payload

            except Exception as exc:
                finished_at = datetime.now(KST).isoformat()
                elapsed = round(time.perf_counter() - start_ts, 2)
                logger.exception("수집 파이프라인 실행 오류: %s", exc)
                if not dry_run:
                    self.db.record_sync_run(
                        started_at=started_at,
                        finished_at=finished_at,
                        trigger_type=trigger_type,
                        status="ERROR",
                        llm_provider=enricher.provider,
                        elapsed_seconds=elapsed,
                        incidents_added=0,
                        news_added=0,
                        feed_health=collector.health_metrics,
                        error_message=str(exc),
                    )
                self._set_status(
                    is_running=False,
                    current_step="오류 발생",
                    last_finished_at=finished_at,
                    last_error=str(exc),
                )
                return self.db.export_payload()

    def start_scheduler(self) -> None:
        def _loop() -> None:
            if self.db.is_empty():
                logger.info("SQLite DB가 비어 있어 최초 실제 데이터 수집을 시작합니다...")
                self.trigger_async(trigger_type="auto")

            while not self._stop_event.is_set():
                next_dt = datetime.now(KST) + timedelta(minutes=self.interval_minutes)
                self._set_status(next_run_at=next_dt.isoformat())
                if self._stop_event.wait(timeout=self.interval_minutes * 60):
                    break
                logger.info("%d분 정기 스케줄에 따라 자동 수집을 실행합니다.", self.interval_minutes)
                self.trigger_async(trigger_type="auto")

        threading.Thread(target=_loop, daemon=True).start()

    def stop_scheduler(self) -> None:
        self._stop_event.set()


# ==============================================================================
# 8. 내장 웹 서버 & REST API 핸들러 (`--serve`)
# ==============================================================================
def create_request_handler(coordinator: CollectionCoordinator, web_root: Path):
    class BreachPulseHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.info("HTTP %s - %s", self.address_string(), fmt % args)

        def _send_json(self, data: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_file(self, path: Path, content_type: str) -> None:
            if not path.exists() or not path.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                return
            raw = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path

            if route == "/api/data":
                payload = coordinator.db.export_payload()
                payload["collectorStatus"] = coordinator.get_status()
                self._send_json(payload)
                return

            if route == "/api/status":
                self._send_json(coordinator.get_status())
                return

            if route in ("/", "/index.html", "/breach_pulse_portal.html"):
                portal_file = web_root / "breach_pulse_portal.html"
                if not portal_file.exists():
                    portal_file = web_root / "index.html"
                self._send_file(portal_file, "text/html; charset=utf-8")
                return

            if route == "/data/breach_data.json":
                payload = coordinator.db.export_payload()
                self._send_json(payload)
                return

            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/collect":
                started, status_obj = coordinator.trigger_async(trigger_type="manual")
                self._send_json(
                    {
                        "started": started,
                        "message": (
                            "실제 위협 데이터 수동 수집을 시작했습니다."
                            if started
                            else "이미 데이터 수집이 진행 중입니다."
                        ),
                        "status": status_obj,
                    },
                    status=HTTPStatus.ACCEPTED if started else HTTPStatus.OK,
                )
                return

            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    return BreachPulseHandler


def init_github_actions_files() -> None:
    wf_path = Path(".github/workflows/update_breach_data.yml")
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    wf_path.write_text(GITHUB_WORKFLOW_TEMPLATE, encoding="utf-8")
    logger.info("GitHub Actions 워크플로우 생성 완료: %s", wf_path)


# ==============================================================================
# 9. CLI 엔트리포인트
# ==============================================================================
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="BreachPulse v4.7 - SQLite DB 기반 자동/수동 위협 인텔리전스 수집기 & 웹 서버"
    )
    parser.add_argument("--db", type=Path, default=Path("data/breach_pulse.db"), help="SQLite DB 파일 경로")
    parser.add_argument("--output", type=Path, default=Path("data/breach_data.json"), help="정적 내보내기 JSON 경로")
    parser.add_argument("--serve", action="store_true", help="웹 포털 + SQLite 조회 API + 수동 수집 API 서버 실행")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="서버 바인드 호스트 (기본: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="서버 포트 (기본: 8000)")
    parser.add_argument("--interval", type=int, default=15, help="서버 모드 자동 수집 주기(분, 기본: 15)")
    parser.add_argument("--max-news", type=int, default=30, help="1회 실행 최대 신규 뉴스 처리 수")
    parser.add_argument("--max-ransom", type=int, default=12, help="1회 실행 최대 랜섬웨어 피해 수")
    parser.add_argument("--max-nvd", type=int, default=4, help="1회 실행 최대 NVD API 상세 조회 수")
    parser.add_argument("--dry-run", action="store_true", help="DB/파일 저장 없이 수집만 테스트")
    parser.add_argument("--init-github", action="store_true", help="GitHub Actions 워크플로우 생성")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.init_github:
            init_github_actions_files()
            return 0

        db = BreachDatabase(args.db)
        coordinator = CollectionCoordinator(
            db=db,
            output_json_path=args.output,
            interval_minutes=args.interval,
            max_news=args.max_news,
            max_ransom=args.max_ransom,
            max_nvd=args.max_nvd,
        )

        if args.serve:
            coordinator.start_scheduler()
            handler_cls = create_request_handler(coordinator, Path.cwd())
            server = ThreadingHTTPServer((args.host, args.port), handler_cls)
            logger.info("=" * 64)
            logger.info("BreachPulse v4.7 서버 실행 중: http://%s:%d", args.host, args.port)
            logger.info("SQLite DB 경로: %s | 자동 수집 주기: %d분", args.db, args.interval)
            logger.info("종료하려면 Ctrl+C를 누르세요.")
            logger.info("=" * 64)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                logger.info("서버를 안전하게 종료합니다...")
                coordinator.stop_scheduler()
                server.server_close()
            return 0

        payload = coordinator.run_sync(trigger_type="cli", dry_run=args.dry_run)
        if coordinator.last_error:
            logger.error("수집 파이프라인 실패로 비정상 종료합니다: %s", coordinator.last_error)
            return 1
        if args.dry_run:
            print(json.dumps(payload["meta"], ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        logger.exception("실행 중 오류가 발생했습니다: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
