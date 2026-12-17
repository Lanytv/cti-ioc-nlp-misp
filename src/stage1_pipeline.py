import os
import re
import json
import time
import glob
import ipaddress
from urllib.parse import urlparse
import pymupdf
import spacy
import tldextract
from bs4 import BeautifulSoup


class Stage1Pipeline:
    def __init__(self):
        self.nlp = spacy.load("en_core_web_sm")
        self.nlp.max_length = 3_000_000
        self.ruler = self.nlp.add_pipe("entity_ruler", before="ner")
        self.ruler.add_patterns([
            {"label": "IOC_HASH_SHA256", "pattern": [{"TEXT": {"REGEX": r"^[a-fA-F0-9]{64}$"}}]},
            {"label": "IOC_HASH_SHA1", "pattern": [{"TEXT": {"REGEX": r"^[a-fA-F0-9]{40}$"}}]},
            {"label": "IOC_HASH_MD5", "pattern": [{"TEXT": {"REGEX": r"^[a-fA-F0-9]{32}$"}}]},
            {"label": "IOC_IP", "pattern": [{"TEXT": {"REGEX": r"^(?:\d{1,3}\.){3}\d{1,3}$"}}]},
            {"label": "IOC_DOMAIN", "pattern": [{"TEXT": {"REGEX": r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}$"}}]},
        ])

        # Dùng bản snapshot nội bộ của IANA TLD để chạy nhanh, không phụ thuộc mạng
        self.tld_ext = tldextract.TLDExtract(suffix_list_urls=())

        self.malicious_keywords = {
            "c2", "command", "control", "malware", "dropper", "backdoor", "payload",
            "attacker", "compromise", "beacon", "download", "exfiltrate", "phishing",
            "trojan", "ransomware", "exploit", "malicious", "ioc", "indicator", "hash",
            "sha256", "sha1", "md5", "implant", "loader", "botnet", "apt", "campaign",
            "threat", "server", "host", "domain", "ip", "url", "sample", "binary",
            "infection", "persistence", "rat", "stealer", "webshell", "adversary"
        }
        self.benign_keywords = {
            "normal", "unaffected", "legitimate", "benign", "example",
            "tutorial", "configure", "maintenance", "documentation"
        }
        self.whitelisted_ips = {
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
            "127.0.0.1", "0.0.0.0", "255.255.255.255"
        }
        self.whitelisted_domains = {
            "google.com", "microsoft.com", "github.com", "githubusercontent.com",
            "virustotal.com", "mandiant.com", "crowdstrike.com", "mitre.org",
            "cisa.gov", "ubuntu.com", "example.com", "twitter.com", "x.com",
            "linkedin.com", "youtube.com", "facebook.com", "wikipedia.org",
            "nist.gov", "cve.org", "w3.org", "cloudflare.com", "amazonaws.com",
            "kaspersky.com", "securelist.com", "talosintelligence.com", "cisco.com",
            "paloaltonetworks.com", "trendmicro.com", "eset.com", "welivesecurity.com",
            "checkpoint.com", "abuseipdb.com", "shodan.io", "adobe.com", "apple.com",
            "mozilla.org", "python.org", "iana.org", "icann.org", "adeo.com.tr",
            "fireeye.com", "symantec.com", "broadcom.com", "mcafee.com", "sophos.com", "ired.team", "praetorian.com", "secureworks.com", "pwc.co.uk", "pwc.com", "us-cert.gov", "cert.org", "jpcert.or.jp", "ncsc.gov.uk", "sans.org", "bleepingcomputer.com", "thehackernews.com", "krebsonsecurity.com", "recordedfuture.com", "proofpoint.com", "sentinelone.com", "cybereason.com", "fortinet.com", "rapid7.com", "malwarebytes.com", "splunk.com", "elastic.co", "alienvault.com", "abuse.ch", "any.run", "hybrid-analysis.com", "urlscan.io", "justice.gov", "fbi.gov", "treasury.gov", "akamai.com", "office.com", "live.com",
            "readthedocs.io", "readthedocs.org", "gitbook.io", "arxiv.org", "ieee.org",
            "acm.org", "medium.com", "blogspot.com", "wordpress.com", "sourceforge.net",
            "pypi.org", "npmjs.com", "stackoverflow.com", "reddit.com"
        }
        self.whitelisted_brand_roots = {
            "google", "microsoft", "amazon", "wikipedia", "github", "youtube",
            "facebook", "twitter", "linkedin", "adobe", "apple", "mozilla",
            "cisco", "kaspersky", "mandiant", "crowdstrike", "paloaltonetworks",
            "symantec", "fireeye", "trendmicro", "fortinet", "checkpoint", "sophos",
            "mcafee", "eset", "cloudflare", "akamai"
        }
        self.ignored_extensions = (
            ".exe", ".dll", ".sys", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
            ".pptx", ".zip", ".rar", ".7z", ".tar", ".gz", ".bin", ".js", ".py", ".ps1",
            ".vbs", ".bat", ".sh", ".cfg", ".ini", ".txt", ".log", ".png", ".jpg",
            ".jpeg", ".gif", ".svg", ".ico", ".css", ".html", ".htm", ".xml", ".json",
            ".php", ".asp", ".aspx", ".jsp", ".so", ".elf", ".apk", ".msi", ".cab",
            ".lnk", ".rtf", ".csv", ".md", ".rs", ".pl", ".rb", ".go", ".c", ".cpp", ".h"
        )

    def _heal_broken_hashes(self, text: str) -> str:
        lines = text.split("\n")
        merged = []
        i = 0
        while i < len(lines):
            cur = lines[i].rstrip()
            if i + 1 < len(lines):
                nxt = lines[i + 1].lstrip()
                m1 = re.search(r"(^|[\s:(\[])([a-fA-F0-9]{8,63})$", cur)
                m2 = re.match(r"^([a-fA-F0-9]{4,63})($|[\s.,;)\]])", nxt)
                if m1 and m2:
                    h1, h2 = m1.group(2), m2.group(1)
                    total = len(h1) + len(h2)
                    # Chỉ nối nếu có ít nhất 1 đoạn bị cắt dở và tổng độ dài đúng chuẩn MD5/SHA1/SHA256
                    if (len(h1) not in (32, 40, 64) or len(h2) not in (32, 40, 64)) and total in (32, 40, 64):
                        merged.append(cur + nxt)
                        i += 2
                        continue
                    # Trường hợp đặc biệt SHA-256 bị cắt 32+32 ngay sau dòng ghi chú SHA-256
                    prev_ctx = (merged[-1] if merged else "") + " " + cur
                    third = lines[i + 2].strip() if i + 2 < len(lines) else ""
                    if (
                        len(h1) == 32 and len(h2) == 32
                        and re.search(r"sha[-\s]?256", prev_ctx, flags=re.IGNORECASE)
                        and not re.match(r"^[a-fA-F0-9]{32}$", third)
                    ):
                        merged.append(cur + nxt)
                        i += 2
                        continue
            merged.append(lines[i])
            i += 1
        return "\n".join(merged)

    def read_document(self, filepath: str) -> tuple[str, int]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext == ".pdf":
            text = ""
            with pymupdf.open(filepath) as doc:
                num_pages = len(doc)
                for page in doc:
                    text += page.get_text("text") + "\n"
            return self._heal_broken_hashes(text), num_pages

        elif ext in (".html", ".htm"):
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                soup = BeautifulSoup(f.read(), "html.parser")
                for tag in soup(["script", "style", "nav", "header", "footer", "aside", "noscript", "form"]):
                    tag.decompose()
                main_region = soup.find("article") or soup.find("main") or soup.body or soup
                return main_region.get_text(separator="\n"), 1

        else:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                return f.read(), 1

    def _strip_reference_sections(self, text: str) -> str:
        """Loại bỏ vùng Tài liệu tham khảo (References/Sources) nhưng vẫn giữ nguyên nếu có Appendix/IOCs phía sau."""
        lines = text.split("\n")
        kept = []
        in_ref = False
        ref_hdr = re.compile(
            r"^\s*(?:\d+(?:\.\d+)*\.?\s+)?(?:references?|bibliography|sources|further\s+reading|citations|external\s+links)\s*:?\s*$",
            flags=re.IGNORECASE,
        )
        ioc_hdr = re.compile(
            r"^\s*(?:\d+(?:\.\d+)*\.?\s+)?(?:appendix|indicators?\s+of\s+compromise|iocs?|file\s+hashes|c2\s+servers?)\b",
            flags=re.IGNORECASE,
        )
        for line in lines:
            s = line.strip()
            if len(s) <= 50 and ref_hdr.match(s):
                in_ref = True
                continue
            if len(s) <= 65 and ioc_hdr.match(s):
                in_ref = False
            if not in_ref:
                kept.append(line)
        return "\n".join(kept)

    def refang(self, text: str) -> str:
        text = text.replace("\r\n", "\n")
        text = re.sub(r"\[\.\]|(\(\.\))|\[dot\]|\(dot\)|\\\.", ".", text, flags=re.IGNORECASE)
        text = re.sub(r"\[:\]|\(:\)", ":", text)
        text = re.sub(r"\bhxxp(s?)\b", r"http\1", text, flags=re.IGNORECASE)
        # Bảo toàn ngắt đoạn để câu không dính liền giữa các mục bảng
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{2,}", "\n", text)
        return text.strip()

    def _is_valid_public_ip(self, ip_str: str, sent_text: str = "") -> bool:
        if ip_str in self.whitelisted_ips:
            return False
        # Chặn số phiên bản phần mềm (VD: Windows 10.0.19041.1, version 2.4.1.0)
        if sent_text and re.search(
            r"(?:version|ver\.?|build|release|windows|v)\s*" + re.escape(ip_str),
            sent_text,
            flags=re.IGNORECASE,
        ):
            return False
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_link_local
            )
        except ValueError:
            return False

    def _is_valid_domain(self, domain_raw: str) -> bool:
        raw = domain_raw.strip(".,;()[]'\"<>:")
        d = raw.lower()
        editorial_prefixes = (
            "blog.", "blogs.", "docs.", "wiki.", "books.", "news.",
            "help.", "support.", "research.", "forum.", "community.", "developer."
        )
        if len(d) < 4 or d.endswith(self.ignored_extensions) or d.startswith(editorial_prefixes):
            return False
        if re.match(r"^\d+(\.\d+)+$", d):
            return False
        # Chặn cú pháp lập trình CamelCase (VD: System.Net.WebClient, WScript.Shell)
        if any(any(c.isupper() for c in seg[1:]) and any(c.islower() for c in seg) for seg in raw.split(".")):
            return False

        ext = self.tld_ext(d)
        # Bắt buộc phải có cả tên miền chính và TLD hợp lệ theo chuẩn IANA
        if not ext.domain or not ext.suffix:
            return False
        reg_domain = f"{ext.domain}.{ext.suffix}".lower()
        if (
            reg_domain in self.whitelisted_domains
            or d in self.whitelisted_domains
            or ext.domain.lower() in self.whitelisted_brand_roots
        ):
            return False
        # Tránh nhầm chuỗi toàn chữ số như 2026.01 hoặc thiếu chữ cái ở phần domain
        if not re.search(r"[a-z]", ext.domain):
            return False
        return True

    def _chunk_text(self, text: str, max_chars: int = 40000) -> list[str]:
        """Chia văn bản dài theo ranh giới dòng để chạy spaCy mượt mà và ít tốn RAM."""
        if len(text) <= max_chars:
            return [text]
        chunks, buf, buf_len = [], [], 0
        for line in text.split("\n"):
            if buf_len + len(line) + 1 > max_chars and buf:
                chunks.append("\n".join(buf))
                buf, buf_len = [], 0
            buf.append(line)
            buf_len += len(line) + 1
        if buf:
            chunks.append("\n".join(buf))
        return chunks

    def extract(self, filepath: str) -> dict:
        t0 = time.perf_counter()
        raw_text, num_pages = self.read_document(filepath)
        raw_text = self._strip_reference_sections(raw_text)
        clean_text = self.refang(raw_text)

        results = []
        seen = set()
        filtered_count = 0

        url_regex = re.compile(r"https?://[^\s\"'<>)\],;]+", flags=re.IGNORECASE)
        editorial_path_regex = re.compile(
            r"/(?:blog|blogs|article|articles|news|post|posts|research|whitepaper|"
            r"docs|wiki|help|support|threat-research|publications|advisories|"
            r"tag|category|author|20\d{2}/\d{2})(?:/|$)",
            flags=re.IGNORECASE,
        )
        ip_port_regex = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}\b")

        chunks = self._chunk_text(clean_text)
        for doc in self.nlp.pipe(chunks):
            for sent in doc.sents:
                sent_text = re.sub(r"\s+", " ", sent.text).strip()
                if len(sent_text) < 5:
                    continue

                # Đánh giá ngữ cảnh câu bằng Lemmatization (chạy 1 lượt, không gọi lại self.nlp)
                lemmas = {tok.lemma_.lower() for tok in sent if not tok.is_stop and not tok.is_punct}
                mal_hits = lemmas.intersection(self.malicious_keywords)
                ben_hits = lemmas.intersection(self.benign_keywords)
                is_malicious_ctx = len(mal_hits) > 0 or len(ben_hits) == 0

                # Thu thập ứng viên từ EntityRuler trong spaCy
                candidates = []
                for ent in sent.ents:
                    if ent.label_.startswith("IOC_"):
                        val = ent.text.strip(".,;()[]'\"<>:")
                        label = ent.label_
                        if label == "IOC_DOMAIN" and val.lower().startswith(("http://", "https://")):
                            val = urlparse(val).hostname or val
                        candidates.append((label, val))

                # Bổ sung trích xuất host từ URL đầy đủ và gắn cờ các URL bài viết/tài liệu tham khảo
                editorial_url_hosts = set()
                for m in url_regex.finditer(sent_text):
                    full_url = m.group(0).rstrip(".,;()[]'\"<>:")
                    parsed = urlparse(full_url)
                    host = (parsed.hostname or "").strip(".,;()[]'\"<>:").lower()
                    if not host:
                        continue
                    if editorial_path_regex.search(parsed.path or ""):
                        editorial_url_hosts.add(host)
                        filtered_count += 1
                        continue
                    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host):
                        candidates.append(("IOC_IP", host))
                    else:
                        candidates.append(("IOC_DOMAIN", host))

                # Bổ sung tách IPv4 từ dạng IP:Port (VD: 136.243.156.120:53252)
                for m in ip_port_regex.finditer(sent_text):
                    candidates.append(("IOC_IP", m.group(1)))

                # Chạy bộ lọc đa tầng trên từng ứng viên
                for label, raw_val in candidates:
                    val = raw_val.strip(".,;()[]'\"<>:")
                    if not val:
                        continue

                    if label == "IOC_IP":
                        if not self._is_valid_public_ip(val, sent_text):
                            filtered_count += 1
                            continue
                    elif label == "IOC_DOMAIN":
                        is_citation_line = bool(re.search(
                            r"^\s*(?:\[\d+\]|\d+\.)\s*https?://|\b(?:retrieved\s+from|available\s+at|accessed\s+on|source\s*:|reference\s*:)\b",
                            sent_text,
                            flags=re.IGNORECASE,
                        ))
                        if is_citation_line or val.lower() in editorial_url_hosts or not self._is_valid_domain(val):
                            filtered_count += 1
                            continue
                        val = val.lower()
                    elif label.startswith("IOC_HASH"):
                        val = val.lower()

                    if not is_malicious_ctx:
                        filtered_count += 1
                        continue

                    if val not in seen:
                        seen.add(val)
                        results.append({
                            "ioc_value": val,
                            "ioc_type": label,
                            "context_triggers": sorted(list(mal_hits)),
                            "source_sentence": sent_text[:250]
                        })

        elapsed = round(time.perf_counter() - t0, 4)
        return {
            "report_name": os.path.basename(filepath),
            "pages": num_pages,
            "processing_time_sec": elapsed,
            "sec_per_page": round(elapsed / max(num_pages, 1), 4),
            "filtered_noise_count": filtered_count,
            "total_iocs": len(results),
            "iocs": results
        }


if __name__ == "__main__":
    pipeline = Stage1Pipeline()
    target_dir = "../data/real_cti_reports"
    os.makedirs("../data/real_outputs", exist_ok=True)

    files = sorted(
        f for f in glob.glob(os.path.join(target_dir, "*"))
        if os.path.isfile(f) and f.lower().endswith((".pdf", ".html", ".htm"))
    )

    print("=== CHẠY GIAI ĐOẠN 1 (HYBRID SPACY NER) TRÊN TẬP BÁO CÁO CTI THẬT ===\n")
    for fpath in files:
        res = pipeline.extract(fpath)
        out_name = os.path.splitext(res["report_name"])[0] + "_iocs.json"
        out_path = os.path.join("../data/real_outputs", out_name)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=4, ensure_ascii=False)
        print(f"[OK] {res['report_name']:<48} | Trang: {res['pages']:>3} | "
              f"IOCs: {res['total_iocs']:>3} | Lọc nhiễu: {res['filtered_noise_count']:>4} | "
              f"TG: {res['processing_time_sec']}s ({res['sec_per_page']}s/trang)")
