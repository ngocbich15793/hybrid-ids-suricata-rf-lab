#!/bin/bash
# ═══════════════════════════════════════════════════════════════
# auto_pipeline.sh  —  IDS Auto Pipeline (WSL)
# Loop: Generate PCAP → Suricata → CICFlowMeter → AI → Dashboard
# ═══════════════════════════════════════════════════════════════

set -e

# ── Cấu hình đường dẫn ──────────────────────────────────────────
BASE_DIR="/mnt/c/Suricata"
PCAP_DIR="$BASE_DIR/pcap"
LOG_DIR="$BASE_DIR/log"
CSV_DIR="$BASE_DIR/csv"
CSV_PREP_DIR="$BASE_DIR/csv_prepared"
AI_OUT_DIR="$BASE_DIR/ai_output"
ALERTS_DIR="$BASE_DIR/alerts"
SCRIPT_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
DASHBOARD_DATA="$BASE_DIR/dashboard/data.json"

# ── Cấu hình CICFlowMeter ────────────────────────────────────────
# Đường dẫn Windows sang WSL format
CICFLOW_JAR="/mnt/c/CICFlowMeter/CICFlowMeter.jar"
CICFLOW_CMD="java -jar $CICFLOW_JAR"

# ── Cấu hình AI model (Windows path dạng WSL) ────────────────────
MODEL_DIR="${MODEL_DIR:-$SCRIPT_DIR/../models}"
BINARY_MODEL="${BINARY_MODEL:-$MODEL_DIR/rf_2017_2018_binary.pkl}"
BINARY_LE="${BINARY_LE:-$MODEL_DIR/label_encoder_binary.pkl}"
BINARY_FEAT="$MODEL_DIR/train_do_an_retrain_2018-20260418T051156Z-3-002/train_do_an_retrain_2018/models/feature_list_binary.pkl"
MULTI_MODEL="$MODEL_DIR/CIC_IDS_RF-20260325T040128Z-3-001/CIC_IDS_RF/rf_top20_model.pkl"
MULTI_FEAT="$MODEL_DIR/CIC_IDS_RF-20260325T040128Z-3-001/CIC_IDS_RF/top20_features.pkl"

# ── Cấu hình vòng lặp ────────────────────────────────────────────
INTERVAL=90        # giây giữa 2 vòng
MAX_LOOPS=0        # 0 = chạy mãi mãi
KEEP_PCAP=5        # giữ lại N file pcap gần nhất

# ── Màu sắc terminal ─────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# ── Tạo thư mục ─────────────────────────────────────────────────
mkdir -p "$PCAP_DIR" "$LOG_DIR" "$CSV_DIR" "$CSV_PREP_DIR" \
         "$AI_OUT_DIR" "$ALERTS_DIR" "$SCRIPT_DIR" \
         "$(dirname $DASHBOARD_DATA)"

# ── Hàm log ──────────────────────────────────────────────────────
log_info()    { echo -e "${CYAN}[$(date '+%H:%M:%S')] INFO  ${NC} $1"; }
log_ok()      { echo -e "${GREEN}[$(date '+%H:%M:%S')] OK    ${NC} $1"; }
log_warn()    { echo -e "${YELLOW}[$(date '+%H:%M:%S')] WARN  ${NC} $1"; }
log_error()   { echo -e "${RED}[$(date '+%H:%M:%S')] ERROR ${NC} $1"; }
log_section() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════${NC}";
                echo -e "${BOLD}${CYAN}  $1${NC}";
                echo -e "${BOLD}${CYAN}══════════════════════════════════════${NC}"; }

# ── Cleanup pcap cũ ──────────────────────────────────────────────
cleanup_old_pcap() {
    local count=$(ls -1 "$PCAP_DIR"/traffic_*.pcap 2>/dev/null | wc -l)
    if [ "$count" -gt "$KEEP_PCAP" ]; then
        ls -1t "$PCAP_DIR"/traffic_*.pcap | tail -n +$((KEEP_PCAP+1)) | xargs rm -f
        log_info "Cleaned up old pcap files (kept $KEEP_PCAP)"
    fi
}

# ── Cập nhật dashboard data ──────────────────────────────────────
update_dashboard() {
    local loop_num=$1
    local pcap_file=$2
    local eve_file="$LOG_DIR/eve.json"
    local ai_file=$3
    local ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Đếm events từ eve.json
    local total_flows=0; local total_alerts=0; local total_dns=0
    if [ -f "$eve_file" ]; then
        total_flows=$(grep -c '"event_type":"flow"' "$eve_file" 2>/dev/null || echo 0)
        total_alerts=$(grep -c '"event_type":"alert"' "$eve_file" 2>/dev/null | tr -d "[:space:]" || echo 0)
        total_dns=$(grep -c '"event_type":"dns"' "$eve_file" 2>/dev/null || echo 0)
    fi

    # Đọc AI output
    local ai_benign=0; local ai_attack=0; local ai_summary="[]"
    if [ -f "$ai_file" ]; then
        ai_benign=$(python3 -c "
import csv
with open('$ai_file') as f:
    r = list(csv.DictReader(f))
    print(sum(1 for x in r if x.get('stage1_label','').upper() == 'BENIGN'))
" 2>/dev/null || echo 0)
        ai_attack=$(python3 -c "
import csv
with open('$ai_file') as f:
    r = list(csv.DictReader(f))
    print(sum(1 for x in r if x.get('stage1_label','').upper() != 'BENIGN'))
" 2>/dev/null || echo 0)
        ai_summary=$(python3 -c "
import csv, json
with open('$ai_file') as f:
    r = list(csv.DictReader(f))
counts = {}
for row in r:
    final = row.get('final_label', '').strip()
    if not final:
        final = row.get('stage1_label', 'Unknown')
    counts[final] = counts.get(final, 0) + 1
out = [{'label': k, 'count': v} for k,v in sorted(counts.items(), key=lambda x: -x[1])]
print(json.dumps(out))
" 2>/dev/null || echo "[]")
    fi

    # Ghi data.json cho dashboard
    cat > "$DASHBOARD_DATA" << EOF
{
  "last_update": "$ts",
  "loop_number": $loop_num,
  "pcap_file": "$(basename $pcap_file)",
  "suricata": {
    "total_flows": $total_flows,
    "total_alerts": $total_alerts,
    "total_dns": $total_dns
  },
  "ai": {
    "benign": $ai_benign,
    "attack": $ai_attack,
    "breakdown": $ai_summary
  },
  "history_file": "$ALERTS_DIR/history.json"
}
EOF
    log_ok "Dashboard data updated -> $DASHBOARD_DATA"
}

# ── Cập nhật history ─────────────────────────────────────────────
update_history() {
    local loop_num=$1; local ts=$2
    local alerts_file=$3
    local history_file="$ALERTS_DIR/history.json"

    python3 - <<PYEOF
import json, os, csv
from datetime import datetime

history_file = "$history_file"
alerts_file  = "$alerts_file"
loop_num     = $loop_num

# Load hoặc tạo mới
if os.path.exists(history_file):
    with open(history_file) as f:
        history = json.load(f)
else:
    history = []

# Đọc alerts mới
entry = {
    "loop": loop_num,
    "timestamp": datetime.utcnow().isoformat() + "Z",
    "alerts": [],
    "attack_count": 0
}
if os.path.exists(alerts_file):
    with open(alerts_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            entry["alerts"].append({
                "src_ip": row.get("src_ip", ""),
                "dst_ip": row.get("dst_ip", ""),
                "label":  row.get("final_label", row.get("stage1_label", "Unknown")),
                "proto":  row.get("Protocol", "")
            })

entry["attack_count"] = sum(1 for a in entry["alerts"] if "BENIGN" not in a["label"].upper())
history.append(entry)
# Giữ 20 vòng gần nhất
history = history[-20:]

with open(history_file, "w") as f:
    json.dump(history, f, indent=2)
print(f"History updated: {len(entry['alerts'])} alerts in loop {loop_num}")
PYEOF
}

# ════════════════════════════════════════════════════════════════
# VÒNG LẶP CHÍNH
# ════════════════════════════════════════════════════════════════

LOOP=0
echo -e "${BOLD}${GREEN}"
echo "  ╔═══════════════════════════════════════╗"
echo "  ║   IDS AUTO PIPELINE — STARTING        ║"
echo "  ║   Interval: ${INTERVAL}s | Keep: ${KEEP_PCAP} PCAPs      ║"
echo "  ╚═══════════════════════════════════════╝"
echo -e "${NC}"

while true; do
    LOOP=$((LOOP + 1))
    TS=$(date +%Y%m%d_%H%M%S)
    PCAP_FILE="$PCAP_DIR/traffic_$TS.pcap"
    CSV_FILE="$CSV_DIR/traffic_$TS.csv"
    CSV_PREP="$CSV_PREP_DIR/traffic_${TS}_prepared.csv"
    AI_FILE="$AI_OUT_DIR/traffic_${TS}_two_stage.csv"
    ALERTS_PREFIX="$ALERTS_DIR/final_alerts_$TS"
    ALERTS_FILE="${ALERTS_PREFIX}.csv"

    log_section "LOOP #$LOOP — $(date '+%Y-%m-%d %H:%M:%S')"

    # ── BƯỚC 1: Sinh PCAP ────────────────────────────────────────
    log_info "Step 1/5: Generating PCAP..."
    if python3 "$SCRIPT_DIR/generate_pcap.py" "$PCAP_FILE" 2>&1; then
        log_ok "PCAP generated: $(basename $PCAP_FILE)"
    else
        log_error "PCAP generation failed! Skipping loop."
        sleep 10; continue
    fi

    # ── BƯỚC 2: Suricata ─────────────────────────────────────────
    log_info "Step 2/5: Running Suricata..."
    rm -f "$LOG_DIR"/*.json "$LOG_DIR"/*.log "$LOG_DIR"/*.txt
    if sudo suricata -r "$PCAP_FILE" -l "$LOG_DIR" -S /var/lib/suricata/rules/suricata.rules -v 2>&1 | \
       grep -E "(Notice|Error|Warning)" ; then
        log_ok "Suricata done. eve.json: $(wc -l < $LOG_DIR/eve.json 2>/dev/null || echo 0) lines"
    else
        log_warn "Suricata finished (check logs)"
    fi

    # ── BƯỚC 3: CICFlowMeter ─────────────────────────────────────────
    log_info "Step 3/5: Running CICFlowMeter..."
    TMP_CSV="$HOME/cicflow_tmp_$TS.csv"

    if python3 "$SCRIPT_DIR/run_cicflow.py" "$PCAP_FILE" "$TMP_CSV" 2>&1; then
        if [ -f "$TMP_CSV" ] && [ -s "$TMP_CSV" ]; then
            cp "$TMP_CSV" "$CSV_FILE"
            rm -f "$TMP_CSV"
            log_ok "CICFlowMeter done: $(wc -l < $CSV_FILE) rows"
        else
            log_warn "CICFlowMeter output empty, skipping AI step"
            rm -f "$TMP_CSV"
            update_dashboard $LOOP $PCAP_FILE ""
            cleanup_old_pcap
            sleep $INTERVAL; continue
        fi
    else
        log_warn "CICFlowMeter failed, skipping steps 3-4"
        update_dashboard $LOOP $PCAP_FILE ""
        cleanup_old_pcap
        sleep $INTERVAL; continue
    fi

    # ── BƯỚC 4: Prepare + AI ─────────────────────────────────────
    log_info "Step 4/5: Running AI pipeline..."
    WIN_CSV=$(wslpath -w "$CSV_FILE")
    WIN_CSV_PREP=$(wslpath -w "$CSV_PREP")
    WIN_AI_OUT=$(wslpath -w "$AI_FILE")

    # Chạy prepare script qua Windows Python
    python3 "$SCRIPT_DIR/../AI/prepare_lab_csv.py" "$CSV_FILE" "$CSV_PREP" 2>&1

    if [ -f "$CSV_PREP" ]; then
        log_ok "Prepare done: $(wc -l < $CSV_PREP) rows"
    else
        log_warn "Prepare failed"
        update_dashboard $LOOP $PCAP_FILE ""
        cleanup_old_pcap
        sleep $INTERVAL; continue
    fi

    # Chạy AI 2 tầng
    python3 "$SCRIPT_DIR/../AI/predict_two_stage.py" \
    "$CSV_PREP" \
    "$BINARY_MODEL" "$BINARY_LE" "$BINARY_FEAT" \
    "$MULTI_MODEL" "$MULTI_FEAT" \
    "$AI_FILE" 2>&1

    # ── BƯỚC 5: Aggregate + Dashboard ────────────────────────────
    log_info "Step 5/5: Aggregating alerts & updating dashboard..."
    python3 "$SCRIPT_DIR/alert_aggregator.py" \
        "$AI_FILE" \
        "$LOG_DIR/eve.json" \
        "$ALERTS_PREFIX" 2>&1 || log_warn "Aggregator failed"

    update_dashboard $LOOP $PCAP_FILE $AI_FILE
    update_history $LOOP $TS $ALERTS_FILE

    log_ok "Loop #$LOOP complete!"
    [ -f "$ALERTS_FILE" ] && log_info "Alerts: $(wc -l < $ALERTS_FILE) rows -> $(basename $ALERTS_FILE)"

    cleanup_old_pcap

    # Kiểm tra max loops
    if [ "$MAX_LOOPS" -gt 0 ] && [ "$LOOP" -ge "$MAX_LOOPS" ]; then
        log_ok "Reached MAX_LOOPS=$MAX_LOOPS. Stopping."
        break
    fi

    log_info "Sleeping ${INTERVAL}s before next loop..."
    sleep $INTERVAL
done
