import os
import sys
import json
from stage1_pipeline import Stage1Pipeline
from enricher import IOCEnricher
from misp_connector import MISPConnector


def run_end_to_end(report_path: str):
    if not os.path.exists(report_path):
        print(f"[!] Không tìm thấy tệp báo cáo: {report_path}")
        sys.exit(1)

    print("=" * 68)
    print(f" BẮT ĐẦU PIPELINE END-TO-END CHO BÁO CÁO: {os.path.basename(report_path)}")
    print("=" * 68)

    # GIAI ĐOẠN 1: Đọc PDF/HTML + Refang + spaCy Hybrid NER
    print("\n[GIAI ĐOẠN 1] Đang trích xuất IOC bằng Hybrid spaCy NER...")
    stage1 = Stage1Pipeline()
    stage1_res = stage1.extract(report_path)
    print(f"  -> Hoàn tất trong {stage1_res['processing_time_sec']}s | "
          f"Trích xuất: {stage1_res['total_iocs']} IOCs | "
          f"Đã lọc nhiễu: {stage1_res['filtered_noise_count']}")

    if stage1_res["total_iocs"] == 0:
        print("[!] Không phát hiện IOC độc hại nào. Dừng quy trình.")
        return

    # GIAI ĐOẠN 2A: Làm giàu dữ liệu IOC (VirusTotal + AbuseIPDB + Caching)
    print("\n[GIAI ĐOẠN 2A] Đang làm giàu dữ liệu IOC (Enrichment)...")
    enricher = IOCEnricher()
    stage1_res["iocs"] = [enricher.enrich_ioc(ioc) for ioc in stage1_res["iocs"]]

    os.makedirs("../data/enriched", exist_ok=True)
    base_name = os.path.splitext(os.path.basename(report_path))[0]
    enriched_path = f"../data/enriched/{base_name}_enriched.json"
    with open(enriched_path, "w", encoding="utf-8") as f:
        json.dump(stage1_res, f, indent=4, ensure_ascii=False)
    print(f"  -> Đã lưu kết quả làm giàu tại: {enriched_path}")

    # GIAI ĐOẠN 2B: Đồng bộ tự động lên nền tảng MISP qua PyMISP
    print("\n[GIAI ĐOẠN 2B] Đang đồng bộ Event & Attributes lên MISP...")
    connector = MISPConnector()
    event_id = connector.push_enriched_report(enriched_path)

    print("=" * 68)
    print(f" HOÀN TẤT QUY TRÌNH END-TO-END | MISP EVENT ID: #{event_id}")
    print("=" * 68)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cách dùng: python3 main_pipeline.py <duong_dan_bao_cao_pdf_hoac_html>")
        print("Ví dụ:     python3 main_pipeline.py ../data/cti_reports/lockbit_report.pdf")
        sys.exit(1)
    run_end_to_end(sys.argv[1])
