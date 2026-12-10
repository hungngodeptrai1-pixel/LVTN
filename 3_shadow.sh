#!/bin/bash
# BUOC 3: AI chi cham diem va ghi log, KHONG chan port. Thu tan cong that o buoc nay de xem diem AI co vuot nguong khong.
cd "$(dirname "$0")"
AI_MODE=shadow sudo -E python3 soar_app.py
