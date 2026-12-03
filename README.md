# 03 Test Suite for SQL Injection

โปรเจกต์สาธิตและทดสอบ **SQL Injection** พร้อมการป้องกันด้วย *parameterized queries*
และชุดทดสอบอัตโนมัติ (pytest) สำหรับส่งเป็นงานในชั้นเรียน

## 📂 โครงสร้างโปรเจกต์

```
sql-injection/
├── README.md
├── .gitignore
├── sql-injection.code-workspace
└── src/sample/
    ├── experiment.py        # โปรแกรมหลัก
    ├── test_experiment.py   # ชุดทดสอบ pytest (22 เทสต์)
    ├── conftest.py          # ให้ import experiment ได้ทุก path
    ├── pytest.ini           # ตั้งค่า coverage
    └── __init__.py
```

## 🧩 เนื้อหาในโปรแกรม (`experiment.py`)

| ฟังก์ชัน | หน้าที่ |
|----------|---------|
| `prepare_data()` | สร้างตาราง `Users` และใส่ข้อมูลตัวอย่าง (Anuthida, saeyang) |
| `attempt_login_vulnerable()` | ล็อกอินแบบ **มีช่องโหว่** (ต่อ string) — เก็บไว้สาธิตการโจมตี |
| `attempt_login()` | ล็อกอินแบบ **ปลอดภัย** (parameterized query) |
| `run_injection_tests()` | รันชุดทดสอบ injection เทียบ vulnerable vs. safe |
| `login()` | ล็อกอินแบบ interactive |

## 🎯 ชุดทดสอบ SQL Injection

สาธิตการโจมตี 4 เทคนิค + 1 control:

1. **Tautology** `' OR '1'='1' --`
2. **Tautology** `' OR 1=1 --`
3. **Injection ในช่องรหัสผ่าน**
4. **UNION SELECT** ปลอมแถวข้อมูล
5. **Legitimate login** (control case)

ทุก payload **ทะลุผ่าน** เวอร์ชัน vulnerable แต่ **ถูกบล็อก** ในเวอร์ชัน safe
→ แสดงให้เห็นผล "ก่อน vs. หลัง" การแก้ด้วย parameterized queries

## ▶️ วิธีรันโปรแกรม

```bash
cd src/sample
python experiment.py
```

## ✅ วิธีรันเทสต์ + ดู coverage

```bash
cd src/sample
python -m pytest
```

ผลลัพธ์: **22 passed**, coverage **95%**
(รายงาน HTML จะถูกสร้างในโฟลเดอร์ `htmlcov/` — เปิดดูได้ที่ `htmlcov/index.html`)

> ต้องติดตั้ง `pytest` และ `pytest-cov` ก่อน: `pip install pytest pytest-cov`

## ⚠️ หมายเหตุด้านความปลอดภัย

`attempt_login_vulnerable()` มีช่องโหว่ **โดยตั้งใจ** เพื่อการเรียนรู้เท่านั้น
ห้ามนำรูปแบบการต่อ string แบบนี้ไปใช้ใน production — ให้ใช้ parameterized query
(`attempt_login()`) เสมอ
