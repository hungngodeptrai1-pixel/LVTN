#!/bin/bash
# BUOC 1: thu du lieu luu luong BINH THUONG (AI tat, khong chan gi). De chay 30-60 phut, KHONG tan cong trong luc nay.
cd "$(dirname "$0")"
AI_MODE=off sudo -E python3 soar_app.py
