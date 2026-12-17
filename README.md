# Hệ thống tự động hóa trích xuất, làm giàu IOC bằng NLP và đồng bộ MISP

Mã nguồn và dữ liệu kiểm thử cho Chuyên đề An toàn hệ thống: **Nghiên cứu ứng dụng NLP trong phân tích và trích xuất IOC từ báo cáo CTI**.

## Yêu cầu môi trường
- Ubuntu 24.04 LTS (WSL 2) + Python 3.12
- Docker Desktop (tích hợp WSL 2) vận hành cụm `misp-docker` (chỉ cần cho Giai đoạn 2B)

## Cài đặt nhanh
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 -m spacy download en_core_web_sm
cd src
# 1. Đánh giá Giai đoạn 1 (Test Case 1 trên 4 báo cáo CTI, Test Case 2 tài liệu sạch & đo RAM)
python3 evaluate_real.py

# 2. Trích xuất IOC hàng loạt ra JSON trung gian
python3 stage1_pipeline.py

# 3. Làm giàu IOC qua Live API (cần cấu hình .env từ .env.example)
python3 enricher.py

# 4. Đồng bộ tự động lên MISP cục bộ qua PyMISP
python3 misp_connector.py

# 5. Chạy quy trình đầu-cuối (End-to-End) trên một báo cáo bất kỳ
python3 main_pipeline.py ../data/cti_reports/lockbit_report.pdf
