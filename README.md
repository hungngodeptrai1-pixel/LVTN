# Hệ thống giám sát và phát hiện tấn công mạng trong mạng doanh nghiệp

Đồ án tốt nghiệp: SOC-lite kết hợp SOAR trên mạng thử nghiệm EVE-NG. Hệ thống thu lưu lượng từng cổng switch mỗi giây bằng SNMP, dùng AI không giám sát để phát hiện tấn công DDoS làm nghẽn băng thông, rồi tự truy vết nguồn, tắt cổng, ghi sự cố và đo thời gian phản ứng.

Điểm chính: **không có ngưỡng băng thông cố định**. Mỗi cổng có một mô hình riêng (Isolation Forest và khoảng cách phía tăng theo trung vị/MAD), tự học mức lưu lượng bình thường của chính cổng đó.

## Cấu trúc thư mục

| File | Vai trò |
|---|---|
| `soar_app.py` | Chương trình chính: thu SNMP, gọi AI chấm điểm, lọc 3 lần trong 40 giây, chính sách từng cổng, sự cố, bảng điều khiển web (Flask), đăng nhập root/admin |
| `auto_block.py` | Thực hiện chặn cổng qua Netmiko: truy vết MAC/VLAN trước khi tắt, `shutdown`, kiểm tra "administratively down", lưu cấu hình, mở lại cổng, nhật ký sự kiện, thông báo Telegram |
| `detector.py` | Nạp mô hình đã huấn luyện và chấm điểm bất thường 0..1 cho từng cổng |
| `features.py` | Phần tính chung cho huấn luyện và chạy thật: `row_features` (log1p), `fit_scale` (trung vị, MAD), `up_distance`, `combine` (điểm cuối, ngưỡng chung 0,8) |
| `train_iforest.py` | Huấn luyện mỗi cổng một mô hình từ `dataset.csv`, tự học ngưỡng, đánh giá Recall/FPR/độ trễ |
| `requirements.txt` | Thư viện Python cần cài |
| `.env.example` | Mẫu biến môi trường (không chứa bí mật thật) |

Các file sinh ra khi chạy (không có trong repo): `dataset.csv`, `iforest_models.joblib`, `iforest_meta.json`, `soar.db`, `soar_events.jsonl`, `blocked_ports.json`, `users.json`, `secret.key`.

## Luồng hoạt động

```
SNMP mỗi giây (4 số: in/out kbps, in/out pps)
  -> detector.score()  (Isolation Forest + khoảng cách phía tăng, điểm 0..1)
  -> điểm >= 0,8 là 1 lần bất thường
  -> đủ 3 lần trong 40 giây
  -> chính sách từng cổng: auto / approve / manual / alert
  -> auto_block: truy vết MAC/VLAN -> shutdown -> kiểm tra -> lưu cấu hình
  -> ghi sự cố INC-xxxx và đo thời gian phản ứng
```

## Cài đặt

Yêu cầu: Python 3.9 trở lên, công cụ `snmpget` (gói `snmp` / net-snmp), máy chạy được tới các switch qua SNMP (UDP 161) và Telnet (TCP 23).

```bash
pip install -r requirements.txt
sudo apt install snmp          # cung cấp lệnh snmpget
cp .env.example .env           # rồi sửa giá trị trong .env
```

## Cách chạy

**Bước 1. Thu dữ liệu bình thường.** Chạy hệ thống khi mạng ở trạng thái bình thường (có lưu lượng nền), để `dataset.csv` được ghi:

```bash
COLLECT_DATA=1 sudo -E python3 soar_app.py
```

Chưa có mô hình thì hệ thống chỉ giám sát và thu dữ liệu, không tự chặn cổng.

**Bước 2. Huấn luyện.** Mỗi cổng một mô hình, chỉ học các giây có `Label = 0`:

```bash
python3 train_iforest.py
```

Kết quả: `iforest_models.joblib` và `iforest_meta.json` (ngưỡng tự học của từng cổng và số liệu đánh giá). Các tùy chọn: `--trees`, `--target-fpr`, `--margin`, `--dist-margin`, `--only`, `--seed`.

**Bước 3. Chạy hệ thống.**

```bash
# thử trước: AI chỉ ghi log, không chặn
AI_MODE=shadow sudo -E python3 soar_app.py

# chạy thật: AI kích hoạt SOAR
AI_MODE=enforce sudo -E python3 soar_app.py
```

Bảng điều khiển mặc định ở cổng 80 (`DASH_PORT` để đổi). Nếu thấy lỗi `Mo hinh cu` hoặc `khong cung mot lan huan luyen`, hãy chạy lại `train_iforest.py` và xóa các file mô hình cũ.

## Đăng nhập và phân quyền

Bảng điều khiển bắt buộc đăng nhập.

| Tài khoản | Quyền |
|---|---|
| `root` | Xem, đánh dấu mốc tấn công, duyệt hoặc từ chối, tắt và mở lại cổng |
| `admin` | Chỉ xem (mọi thao tác ghi bị chặn ở phía máy chủ, trả 403) |

Mật khẩu mặc định chỉ dùng cho thử nghiệm: bằng tên tài khoản (`root`/`root`, `admin`/`admin`). Khi dùng thật hãy đặt `ROOT_PASSWORD` và `ADMIN_PASSWORD`. Đăng nhập sai 5 lần thì khóa 60 giây.

## Biến môi trường chính

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `AI_MODE` | `enforce` | `off`, `shadow` (chỉ ghi log), `enforce` (kích hoạt SOAR) |
| `CONSECUTIVE` | `3` | Số lần bất thường cần có trong cửa sổ |
| `ANOMALY_SPAN_SEC` | `40` | Độ rộng cửa sổ đếm (giây) |
| `COLLECT_DATA` | `1` | Ghi `dataset.csv` để huấn luyện |
| `MAX_DATASET_MB` | `800` | Dừng ghi khi `dataset.csv` đạt dung lượng này |
| `HISTORY_HOURS` | `12` | Số giờ lịch sử lưu trong `soar.db` |
| `AUTO_REOPEN_SEC` | `0` | Lớn hơn 0 thì tự mở lại cổng sau số giây này |
| `SNMP_COMMUNITY` | `public` | Community SNMP v2c |
| `TELNET_USER`, `TELNET_PASS`, `TELNET_SECRET` | xem `.env.example` | Tài khoản vào switch để tắt cổng |
| `CORE_SWITCHES` | `192.168.99.11,192.168.99.22` | Switch lõi dùng tra ARP/DHCP |
| `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID` | trống | Thông báo Telegram (tùy chọn) |
| `ROOT_PASSWORD`, `ADMIN_PASSWORD` | tên tài khoản | Mật khẩu đăng nhập bảng điều khiển |
| `DASH_PORT` | `80` | Cổng web |
| `DASH_SECRET` | tự sinh | Khóa phiên đăng nhập |
| `SESSION_HOURS` | `8` | Thời hạn phiên đăng nhập |

## An toàn

- Chỉ các cổng trong `ALLOWED_BLOCK_PORTS` (và `APPROVAL_PORTS` khi được duyệt) mới bị tắt tự động. Cổng ngoài danh sách bị từ chối, nên AI báo nhầm không làm tắt cổng uplink hay cổng lõi.
- Cooldown 300 giây giữa hai lần chặn cùng một cổng.
- Truy vết MAC/VLAN thực hiện **trước** khi tắt cổng, vì tắt cổng thì switch xóa bảng MAC của cổng đó.
- Chế độ `shadow` cho phép chạy thử AI mà không tác động mạng.

## Hạn chế

- Chỉ thử trong EVE-NG, ít thiết bị, lưu lượng nền do tác giả tạo; chưa kiểm chứng trên mạng thật.
- Chỉ xét flood băng thông từ bên trong mạng; chỉ biết "khác bình thường", không phân loại tấn công.
- Cổng nền rất thấp và ổn định có thể bị báo nhầm khi tăng nhẹ.
- Telnet và SNMP v2c không mã hóa; môi trường thật nên dùng SSH và SNMPv3.

## Ghi chú

Thông tin triển khai chi tiết, kết quả thử nghiệm và phân tích nằm trong báo cáo đồ án.
