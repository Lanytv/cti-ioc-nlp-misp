import os
import re
import json
import glob
import psutil
from stage1_pipeline import Stage1Pipeline


def baseline_regex_extract(clean_text: str) -> dict:
    ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", clean_text))
    domains = {d.lower() for d in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b", clean_text)}
    hashes = {h.lower() for h in re.findall(
        r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b", clean_text
    )}
    return {"IOC_IP": ips, "IOC_DOMAIN": domains, "IOC_HASH": hashes}


def calc_metrics(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * p * r) / (p + r) if (p + r) > 0 else 0.0
    return round(p * 100, 2), round(r * 100, 2), round(f1 * 100, 2)


def find_report_path(filename: str) -> str | None:
    for folder in ["../data/real_cti_reports", "../data/cti_reports", "../data"]:
        candidate = os.path.join(folder, filename)
        if os.path.exists(candidate):
            return candidate
    return None


def main():
    pipe = Stage1Pipeline()

    with open("../data/real_ground_truth.json", "r", encoding="utf-8") as f:
        gt_data = json.load(f)

    cats = ["IOC_IP", "IOC_DOMAIN", "IOC_HASH"]
    stats = {
        "Regex": {c: {"tp": 0, "fp": 0, "fn": 0} for c in cats},
        "Hybrid": {c: {"tp": 0, "fp": 0, "fn": 0} for c in cats},
    }

    print("=" * 84)
    print(" 1. THỐNG KÊ HIỆU NĂNG XỬ LÝ TRÊN TẬP BÁO CÁO CTI THỰC TẾ")
    print("=" * 84)
    print(f"{'Tên báo cáo':<46} | {'Trang':>5} | {'IOCs':>4} | {'Lọc nhiễu':>9} | {'TG (s)':>7} | {'s/trang':>7}")
    print("-" * 84)

    error_samples = []
    for fname, truth in gt_data.items():
        fpath = find_report_path(fname)
        if not fpath:
            continue

        raw_text, _ = pipe.read_document(fpath)
        clean_text = pipe.refang(raw_text)
        regex_pred = baseline_regex_extract(clean_text)

        res = pipe.extract(fpath)
        print(f"{fname:<46} | {res['pages']:>5} | {res['total_iocs']:>4} | "
              f"{res['filtered_noise_count']:>9} | {res['processing_time_sec']:>7} | {res['sec_per_page']:>7}")

        hybrid_pred = {c: set() for c in cats}
        for item in res["iocs"]:
            t = "IOC_HASH" if item["ioc_type"].startswith("IOC_HASH") else item["ioc_type"]
            if t in hybrid_pred:
                hybrid_pred[t].add(item["ioc_value"].lower())

        for c in cats:
            gt_set = {x.lower() for x in truth.get(c, [])}
            for method, pred in [("Regex", regex_pred[c]), ("Hybrid", hybrid_pred[c])]:
                stats[method][c]["tp"] += len(pred & gt_set)
                stats[method][c]["fp"] += len(pred - gt_set)
                stats[method][c]["fn"] += len(gt_set - pred)

            h_fp = sorted(hybrid_pred[c] - gt_set)
            h_fn = sorted(gt_set - hybrid_pred[c])
            if h_fp or h_fn:
                error_samples.append((fname, c, h_fp[:5], h_fn[:5]))

    print("\n" + "=" * 84)
    print(" 2. SO SÁNH ĐỘ CHÍNH XÁC: REGEX THUẦN (BASELINE) vs HYBRID SPACY NER")
    print("=" * 84)
    for method in ["Regex", "Hybrid"]:
        print(f"\n--- Phương pháp: {method} ---")
        print(f"{'Nhóm IOC':<12} | {'TP':>4} | {'FP':>4} | {'FN':>4} | {'Precision':>10} | {'Recall':>8} | {'F1-score':>9}")
        print("-" * 68)
        tot_tp = tot_fp = tot_fn = 0
        for c in cats:
            s = stats[method][c]
            p, r, f1 = calc_metrics(s["tp"], s["fp"], s["fn"])
            print(f"{c:<12} | {s['tp']:>4} | {s['fp']:>4} | {s['fn']:>4} | {p:>9.2f}% | {r:>7.2f}% | {f1:>8.2f}%")
            tot_tp += s["tp"]
            tot_fp += s["fp"]
            tot_fn += s["fn"]
        p, r, f1 = calc_metrics(tot_tp, tot_fp, tot_fn)
        print("-" * 68)
        print(f"{'TỔNG HỢP':<12} | {tot_tp:>4} | {tot_fp:>4} | {tot_fn:>4} | {p:>9.2f}% | {r:>7.2f}% | {f1:>8.2f}%")

    if error_samples:
        print("\n--- Mẫu sai số Hybrid NER (phục vụ mục Phân tích sai số Chương 3) ---")
        for fname, c, fps, fns in error_samples:
            print(f"  [{fname} | {c}] FP mẫu: {fps} | FN mẫu: {fns}")

    print("\n" + "=" * 84)
    print(" 3. TEST CASE 2: KIỂM SOÁT DƯƠNG TÍNH GIẢ TRÊN TÀI LIỆU IT LÀNH TÍNH")
    print("=" * 84)
    benign_files = sorted(glob.glob("../data/benign_docs/*"))
    print(f"{'Tài liệu lành tính':<32} | {'Regex FP':>9} | {'Hybrid FP':>10} | {'Tỷ lệ giảm nhiễu':>17}")
    print("-" * 78)
    for bf in benign_files:
        raw_b, _ = pipe.read_document(bf)
        r_pred = baseline_regex_extract(pipe.refang(raw_b))
        r_fp = sum(len(v) for v in r_pred.values())
        h_fp = pipe.extract(bf)["total_iocs"]
        red = round((1 - h_fp / r_fp) * 100, 2) if r_fp > 0 else 100.0
        print(f"{os.path.basename(bf):<32} | {r_fp:>9} | {h_fp:>10} | {red:>16.2f}%")

    mem_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 1)
    print(f"\n[HIỆU NĂNG] Bộ nhớ RAM tiêu thụ của tiến trình Hybrid spaCy NER: {mem_mb} MB")


if __name__ == "__main__":
    main()
