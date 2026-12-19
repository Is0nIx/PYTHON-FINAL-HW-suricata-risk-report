"""Учебный мониторинг: события Suricata и оценки CVSS из Vulners."""

import json
import os
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd
import requests

ROOT = Path(__file__).resolve().parent
API_URL = "https://vulners.com/api/v3/search/id"
# Фиксированный учебный список, не связанный с адресами из журнала.
CVE_IDS = ["CVE-2023-6548", "CVE-2023-6549"]
ALERT_LIMIT = 3
CVSS_LIMIT = 7.0


def read_alerts(path):
    counts = Counter()
    with path.open(encoding="utf-8-sig") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if event["event_type"] == "alert":
                    address = str(ip_address(event["dest_ip"]))
                    counts[address] += 1
            except (ValueError, KeyError, TypeError):
                print("Suricata: пропущена некорректная запись.")
    return counts


def vulnerability_scores(sample):
    key = os.getenv("VULNERS_KEY", "").strip()
    if key:
        try:
            response = requests.post(
                API_URL,
                headers={"X-Api-Key": key},
                json={"id": CVE_IDS, "fields": ["*"]},
                timeout=10,
                allow_redirects=False,
            )
            if response.status_code != 200:
                print(f"Vulners: HTTP {response.status_code}. Использую учебный ответ.")
            else:
                return cvss_scores(response.json()), "Vulners API"
        except requests.RequestException:
            print("Vulners: не удалось выполнить запрос. Использую учебный ответ.")
        except (ValueError, TypeError, KeyError, AttributeError):
            print("Vulners: в ответе нет распознанных оценок CVSS. Использую учебный ответ.")
    else:
        print("Vulners: ключ не задан. Использую учебный ответ из документации.")

    with sample.open(encoding="utf-8-sig") as file:
        return cvss_scores(json.load(file)), "Vulners (учебный ответ)"


def cvss_scores(payload):
    documents = payload["data"]["documents"]
    scores = {}
    for cve in CVE_IDS:
        item = documents.get(cve) or documents.get(f"CVELIST:{cve}")
        if not isinstance(item, dict):
            continue
        cvss3 = item.get("cvss3") or {}
        metrics = []
        if isinstance(cvss3, dict):
            metrics = [cvss3.get("cvssV31"), cvss3.get("cvssV3"), cvss3]
        # При другом формате CVSS 3.x берём сводную оценку самого Vulners.
        metrics.append(item.get("cvss"))
        for metric in metrics:
            if not isinstance(metric, dict):
                continue
            data = metric.get("cvssData")
            if isinstance(data, dict):
                metric = data
            value = metric.get("baseScore", metric.get("score"))
            try:
                score = float(value)
            except (TypeError, ValueError):
                continue
            if 0 <= score <= 10:
                scores[cve] = score
                break
    if not scores:
        raise ValueError("Нет оценок CVSS")
    return scores

def save_chart(counts, path):
    top = counts.most_common(5)
    fig, axis = plt.subplots(figsize=(7, 3.8))
    if top:
        ips, quantities = zip(*top)
        bars = axis.barh(ips, quantities, color="#366f9e")
        axis.invert_yaxis()
        axis.bar_label(bars, padding=4)
        axis.set_xlim(0, max(quantities) * 1.18)
    else:
        axis.text(0.5, 0.5, "Нет предупреждений", ha="center", transform=axis.transAxes)
    axis.set_title("Suricata: топ-5 IP назначения")
    axis.set_xlabel("Количество предупреждений")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main():
    counts = read_alerts(ROOT / "samples" / "eve.jsonl")
    scores, source = vulnerability_scores(ROOT / "samples" / "vulners.json")
    rows = []
    for address, count in counts.most_common():
        flag = count >= ALERT_LIMIT
        rows.append(["Suricata", address, "Число предупреждений", str(count), "Да" if flag else "Нет"])
        if flag:
            print(f"[УВЕДОМЛЕНИЕ] Suricata: {address}, предупреждений: {count}.")

    for cve, score in scores.items():
        flag = score >= CVSS_LIMIT
        rows.append([source, cve, "CVSS", f"{score:g}", "Да" if flag else "Нет"])
        if flag:
            print(f"[УВЕДОМЛЕНИЕ] {source}: {cve}, CVSS {score:g}.")

    output = ROOT / "results"
    output.mkdir(exist_ok=True)
    columns = ["Источник", "IP или CVE", "Показатель", "Значение", "Уведомление"]
    pd.DataFrame(rows, columns=columns).to_csv(
        output / "report.csv", index=False, encoding="utf-8-sig"
    )
    save_chart(counts, output / "top_ips.png")
    print(f"Обработано предупреждений Suricata: {sum(counts.values())}. Оценок CVSS: {len(scores)}.")
    print("Файлы: results/report.csv, results/top_ips.png")


if __name__ == "__main__":
    main()
