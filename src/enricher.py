import os
import json
import time
import glob
import requests


def load_env_file(env_path: str):
    """Tự động nạp biến môi trường từ tệp .env (không phụ thuộc thư viện ngoài)."""
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


class IOCEnricher:
    def __init__(self, cache_path="../data/ioc_cache.json", cache_ttl_sec=86400):
        # Nạp khóa API từ ~/cti-ioc-project/.env
        env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.env")
        load_env_file(env_path)

        self.vt_api_key = os.getenv("VT_API_KEY", "").strip()
        self.abuse_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

        if not self.vt_api_key or not self.abuse_api_key:
            raise ValueError("[!] Thiếu VT_API_KEY hoặc ABUSEIPDB_API_KEY trong tệp .env!")

        self.cache_path = cache_path
        self.cache_ttl = cache_ttl_sec
        self.cache = self._load_cache()

        # Quản lý Rate Limit cho VirusTotal Public API (4 request/phút -> nghỉ 15.5s/lượt)
        self.last_vt_call = 0.0
        self.vt_delay = 15.5

    def _load_cache(self) -> dict:
        if os.path.exists(self.cache_path):
            with open(self.cache_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _save_cache(self):
        os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump(self.cache, f, indent=4, ensure_ascii=False)

    def _get_from_cache(self, ioc_value: str):
        entry = self.cache.get(ioc_value)
        if entry and (time.time() - entry.get("cached_at", 0) < self.cache_ttl):
            return entry["data"]
        return None

    def _respect_vt_rate_limit(self):
        elapsed = time.time() - self.last_vt_call
        if self.last_vt_call > 0 and elapsed < self.vt_delay:
            wait_sec = round(self.vt_delay - elapsed, 1)
            print(f"    [RATE LIMIT] Chờ {wait_sec}s để tuân thủ hạn mức 4 req/phút của VirusTotal...")
            time.sleep(wait_sec)
        self.last_vt_call = time.time()

    def _request_with_retry(self, url: str, headers: dict, params: dict = None, max_retries: int = 3):
        """Gửi HTTP GET có cơ chế chịu lỗi (tự nghỉ và thử lại khi gặp HTTP 429 hoặc lỗi mạng)."""
        for attempt in range(max_retries):
            try:
                resp = requests.get(url, headers=headers, params=params, timeout=15)
                if resp.status_code == 200:
                    return 200, resp.json()
                elif resp.status_code == 404:
                    return 404, None
                elif resp.status_code == 429:
                    wait_sec = 20 * (2 ** attempt)
                    print(f"    [!] HTTP 429 (Too Many Requests). Tạm nghỉ {wait_sec}s rồi thử lại...")
                    time.sleep(wait_sec)
                else:
                    return resp.status_code, None
            except requests.RequestException as e:
                print(f"    [!] Lỗi kết nối ({e}). Thử lại lần {attempt + 1}/{max_retries}...")
                time.sleep(5)
        return 0, None

    def query_virustotal(self, ioc_value: str, ioc_type: str) -> dict:
        self._respect_vt_rate_limit()

        if ioc_type == "IOC_IP":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"
        elif ioc_type == "IOC_DOMAIN":
            url = f"https://www.virustotal.com/api/v3/domains/{ioc_value}"
        else:
            url = f"https://www.virustotal.com/api/v3/files/{ioc_value}"

        headers = {"x-apikey": self.vt_api_key}
        status, payload = self._request_with_retry(url, headers=headers)

        if status == 200 and payload:
            attrs = payload.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            susp = stats.get("suspicious", 0)
            total = sum(stats.values()) or 1
            threat_label = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A")
            return {
                "source": "VirusTotal API v3",
                "found": True,
                "malicious": mal,
                "suspicious": susp,
                "harmless": stats.get("harmless", 0),
                "detection_ratio": f"{mal}/{total}",
                "country": attrs.get("country", "N/A"),
                "as_owner": attrs.get("as_owner", "N/A"),
                "popular_threat_label": threat_label
            }
        elif status == 404:
            return {"source": "VirusTotal API v3", "found": False, "malicious": 0, "detection_ratio": "0/0"}
        else:
            return {"source": "VirusTotal API v3", "found": False, "status": f"HTTP {status}", "malicious": 0}

    def query_abuseipdb(self, ip_value: str) -> dict:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": self.abuse_api_key, "Accept": "application/json"}
        params = {"ipAddress": ip_value, "maxAgeInDays": "90"}

        status, payload = self._request_with_retry(url, headers=headers, params=params)
        if status == 200 and payload:
            data = payload.get("data", {})
            return {
                "source": "AbuseIPDB API v2",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "country_code": data.get("countryCode", "N/A"),
                "isp": data.get("isp", "N/A"),
                "total_reports": data.get("totalReports", 0)
            }
        return {"source": "AbuseIPDB API v2", "status": f"HTTP {status}", "abuse_confidence_score": 0}

    def enrich_ioc(self, item: dict) -> dict:
        val = item["ioc_value"]
        ioc_type = item["ioc_type"]

        # 1. Kiểm tra Cache cục bộ trước
        cached = self._get_from_cache(val)
        if cached:
            print(f"  [CACHE HIT] {ioc_type:<15} | {val} -> {cached['verdict']}")
            enrichment = cached
        else:
            print(f"  [API CALL]  {ioc_type:<15} | {val}")
            vt_res = self.query_virustotal(val, ioc_type)
            enrichment = {"virustotal": vt_res}

            if ioc_type == "IOC_IP":
                enrichment["abuseipdb"] = self.query_abuseipdb(val)

            # Đánh giá tổng hợp mức độ nguy hiểm
            vt_mal = vt_res.get("malicious", 0)
            abuse_score = enrichment.get("abuseipdb", {}).get("abuse_confidence_score", 0)
            if vt_mal >= 5 or abuse_score >= 50:
                verdict = "MALICIOUS"
            elif vt_mal > 0 or abuse_score >= 20:
                verdict = "SUSPICIOUS"
            else:
                verdict = "UNKNOWN_OR_CLEAN"

            enrichment["verdict"] = verdict
            enrichment["confirmed_malicious"] = verdict in ("MALICIOUS", "SUSPICIOUS")

            print(f"    -> Kết quả: {verdict} | VT: {vt_res.get('detection_ratio', 'N/A')}"
                  + (f" | AbuseIPDB: {abuse_score}% ({enrichment['abuseipdb'].get('country_code', 'N/A')})"
                     if ioc_type == "IOC_IP" else ""))

            # Lưu vào Cache
            self.cache[val] = {"cached_at": time.time(), "data": enrichment}
            self._save_cache()

        enriched_item = dict(item)
        enriched_item["enrichment"] = enrichment
        enriched_item["confirmed_malicious"] = enrichment.get("confirmed_malicious", False)
        return enriched_item

    def process_stage1_outputs(self, input_dir="../data/outputs"):
        os.makedirs("../data/enriched", exist_ok=True)
        files = sorted(glob.glob(os.path.join(input_dir, "*_iocs.json")))

        if not files:
            print(f"[!] Không tìm thấy tệp *_iocs.json nào trong {input_dir}")
            return

        for fpath in files:
            with open(fpath, "r", encoding="utf-8") as f:
                report_data = json.load(f)

            print(f"\n=== ĐANG LÀM GIÀU BÁO CÁO: {report_data['report_name']} ===")
            report_data["iocs"] = [self.enrich_ioc(ioc) for ioc in report_data["iocs"]]

            out_name = os.path.basename(fpath).replace("_iocs.json", "_enriched.json")
            out_path = os.path.join("../data/enriched", out_name)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=4, ensure_ascii=False)
            print(f"[OK] Đã xuất dữ liệu làm giàu tại: {out_path}")


if __name__ == "__main__":
    enricher = IOCEnricher()
    print("*** KHỞI CHẠY MODULE LÀM GIÀU IOC | CHẾ ĐỘ: LIVE API (VirusTotal + AbuseIPDB) ***")
    enricher.process_stage1_outputs()
