import os
import json
import glob
import urllib3
from pymisp import PyMISP, MISPEvent, MISPAttribute

# Tắt cảnh báo chứng chỉ SSL tự ký khi kết nối MISP cục bộ tại https://localhost
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def load_env_file(env_path: str):
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


class MISPConnector:
    def __init__(self):
        env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.env")
        load_env_file(env_path)

        self.misp_url = os.getenv("MISP_URL", "https://localhost").strip()
        self.misp_key = os.getenv("MISP_KEY", "").strip()

        if not self.misp_key or "DAN_AUTHKEY" in self.misp_key:
            raise ValueError("[!] Chưa cấu hình MISP_KEY hợp lệ trong tệp .env!")

        self.misp = PyMISP(self.misp_url, self.misp_key, ssl=False)

        # Ánh xạ loại thực thể spaCy NER -> (Category, Type) chuẩn của MISP
        self.type_mapping = {
            "IOC_IP": ("Network activity", "ip-dst"),
            "IOC_DOMAIN": ("Network activity", "domain"),
            "IOC_HASH_MD5": ("Payload delivery", "md5"),
            "IOC_HASH_SHA1": ("Payload delivery", "sha1"),
            "IOC_HASH_SHA256": ("Payload delivery", "sha256"),
        }

    def push_enriched_report(self, enriched_json_path: str):
        with open(enriched_json_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # 1. Khởi tạo MISP Event tương ứng với báo cáo CTI
        event = MISPEvent()
        event.info = f"[Auto-NLP] CTI Report Analysis: {data['report_name']}"
        event.distribution = 0        # 0: Your organisation only
        event.threat_level_id = 1     # 1: High
        event.analysis = 2            # 2: Completed
        event.add_tag("tlp:amber")
        event.add_tag("cti:auto-nlp-extracted")

        # 2. Chuyển đổi từng IOC đã làm giàu thành MISP Attribute
        added_count = 0
        for item in data.get("iocs", []):
            mapping = self.type_mapping.get(item["ioc_type"])
            if not mapping:
                continue
            category, misp_type = mapping

            enrichment = item.get("enrichment", {})
            vt = enrichment.get("virustotal", {})
            abuse = enrichment.get("abuseipdb", {})
            verdict = enrichment.get("verdict", "UNKNOWN")
            is_malicious = bool(item.get("confirmed_malicious", False))

            # Ghép thông tin làm giàu + câu bằng chứng gốc vào trường comment
            comment_parts = [
                f"Verdict: {verdict}",
                f"VT: {vt.get('detection_ratio', 'N/A')}"
            ]
            if vt.get("popular_threat_label") and vt.get("popular_threat_label") != "N/A":
                comment_parts.append(f"Malware: {vt['popular_threat_label']}")
            if abuse:
                comment_parts.append(
                    f"AbuseIPDB: {abuse.get('abuse_confidence_score', 0)}% "
                    f"({abuse.get('country_code', 'N/A')} - {abuse.get('isp', 'N/A')})"
                )
            comment_parts.append(f"Context: {item.get('source_sentence', '')[:120]}")

            attr = MISPAttribute()
            attr.category = category
            attr.type = misp_type
            attr.value = item["ioc_value"]
            attr.to_ids = is_malicious  # Chỉ bật cờ IDS cho IOC đã xác thực độc hại
            attr.comment = " | ".join(comment_parts)

            if is_malicious:
                attr.add_tag("virustotal:malicious")

            event.add_attribute(**attr)
            added_count += 1

        # 3. Đẩy Event lên máy chủ MISP và công bố (Publish)
        created = self.misp.add_event(event, pythonify=True)
        self.misp.publish(created)

        print(f"[SUCCESS] Báo cáo: {data['report_name']}")
        print(f"          -> MISP Event ID: {created.id} | Tổng Attributes: {added_count}")
        print(f"          -> Xem trực tiếp: {self.misp_url}/events/view/{created.id}\n")
        return created.id

    def push_all_enriched(self, enriched_dir="../data/enriched"):
        files = sorted(glob.glob(os.path.join(enriched_dir, "*_enriched.json")))
        if not files:
            print(f"[!] Không tìm thấy tệp *_enriched.json nào trong {enriched_dir}")
            return
        for fpath in files:
            self.push_enriched_report(fpath)


if __name__ == "__main__":
    print("*** KHỞI CHẠY MODULE ĐỒNG BỘ TỰ ĐỘNG LÊN NỀN TẢNG MISP (PyMISP) ***\n")
    connector = MISPConnector()
    connector.push_all_enriched()
