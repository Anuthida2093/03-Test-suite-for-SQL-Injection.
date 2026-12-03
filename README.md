# SQL Injection - Test Suite

งานนี้เป็นการต่อยอดจากโปรแกรม SQL Injection ที่เรียนในคลาส โดยเพิ่มชุดทดสอบการโจมตีเข้าไป

## ทำอะไรไปบ้าง

ของเดิมในคลาสมีแค่หน้า login อันเดียว หนูเลยเพิ่มส่วนทดสอบ SQL Injection เข้าไปหลายแบบ
เพื่อให้เห็นว่าถ้าเขียนโค้ดไม่ดีจะโดนเจาะได้ยังไง แล้วถ้าแก้ให้ถูกวิธีจะกันได้ยังไง

payload ที่ลองใส่มี 4 แบบ
- `' OR '1'='1' --`  (ทำให้เงื่อนไขเป็นจริงเสมอ)
- `' OR 1=1 --`
- ใส่ในช่อง password แทน username
- ใช้ UNION SELECT ปลอมข้อมูลขึ้นมา

แล้วก็มีเคสที่ login ถูกต้องจริงๆ ไว้เทียบด้วย

## โค้ดแบ่งเป็น 2 เวอร์ชัน

ในไฟล์ `experiment.py` ผมทำไว้ 2 แบบให้เทียบกัน
- `attempt_login_vulnerable()` — แบบเดิมที่เอา input มาต่อ string ตรงๆ อันนี้โดนเจาะได้
- `attempt_login()` — แก้ใหม่ให้ใช้ parameterized query (`?`) อันนี้กัน injection ได้

พอรันจะเห็นว่า payload เดียวกัน ฝั่ง vulnerable ล็อกอินผ่าน แต่ฝั่งที่แก้แล้วโดนปฏิเสธหมด

## ไฟล์ในโปรเจกต์

- `src/sample/experiment.py` — โปรแกรมหลัก
- `src/sample/test_experiment.py` — เทสต์ที่เขียนด้วย pytest
- `pytest.ini`, `conftest.py` — ไฟล์ตั้งค่าให้รันเทสต์ได้

## วิธีรัน

รันโปรแกรม
```
cd src/sample
python experiment.py
```

รันเทสต์
```
cd src/sample
python -m pytest
```

เทสต์ผ่านหมด 22 อัน coverage ประมาณ 95%

## หมายเหตุ

ฟังก์ชัน `attempt_login_vulnerable()` ตั้งใจเขียนให้มีช่องโหว่เพื่อใช้สาธิตเฉยๆ
ของจริงควรใช้ parameterized query เสมอ
