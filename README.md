# Real-Time ML-Based Network IDS

نظام كشف تسلل شبكي بيستخدم Machine Learning: بيتدرب على CIC-IDS2017، بيقارن بين 7 موديلات، وبيشتغل **لايف** على الشبكة. تهاجم من Kali فيطلّع Alert فيه نوع الهجمة وIP وMAC المهاجم.

## الملفات

| الملف | وظيفته |
|---|---|
| `features.py` | استخراج الـFlow Features (نفس أسماء CIC-IDS2017) - مشترك بين التدريب واللايف |
| `01_train_compare_ids.py` | تدريب 7 موديلات، مقارنة، اختيار الأفضل، حفظ `ids_model.joblib` |
| `02_live_ids.py` | التقاط الباكتات → Flows → تصنيف → Alerts (+ وضع Collect + حظر iptables) |
| `03_dashboard.py` | داشبورد Streamlit لايف |
| `04_demo_replay.py` | **وضع تجريبي** بيشغّل الداشبورد من غير شبكة (شوف قسم Demo mode) |
| `attack_scripts.sh` | هجمات nmap / hping3 / hydra من Kali |
| `requirements.txt` | المكتبات |

## الـLab (VirtualBox)

- جهازين: **Kali** (المهاجم) و**Ubuntu** (الضحية + الـIDS).
- Network Adapter ثاني للاتنين = **Host-only Adapter** (نفس الشبكة، مثلاً `192.168.56.0/24`).
- Kali: `192.168.56.10` - Ubuntu: `192.168.56.20` (أو اللي VirtualBox يدّيهولك، شوفه بـ`ip a`).
- على Ubuntu:
  ```bash
  sudo apt install -y openssh-server apache2 python3-pip libpcap-dev
  pip install -r requirements.txt
  ```
- اعرف اسم الـinterface الخاص بالـHost-only (مثلاً `enp0s8`) من `ip a`.

## خطوات التشغيل

**1) التدريب** (أفضل على Colab أو جهاز قوي)
```bash
# حط ملفات CIC-IDS2017 (MachineLearningCVE) في فولدر data/
python 01_train_compare_ids.py     # أو افتحه كنوتبوك في VS Code
```
الناتج: `ids_model.joblib`, `model_comparison.csv`, `model_comparison.png`, `confusion_matrix.png`, `feature_importance.png`.
انسخ `ids_model.joblib` + `features.py` لجهاز Ubuntu.

**2) (مهم جداً) اجمع داتا من الـLab بتاعك**
الموديل اللي اتدرب على الداتاسيت لوحده ممكن يدّي نتايج أضعف على ترافيك الـLab (الأدوات والشبكة مختلفة). الحل إنك تضيف عينات من الـLab:
```bash
# على Ubuntu: اجمع كل نوع لوحده، وشغّل الهجمة المناسبة من Kali وقت الجمع
sudo python3 02_live_ids.py --iface enp0s8 --collect PortScan       --only-src 192.168.56.10 --out own_data/portscan.csv
sudo python3 02_live_ids.py --iface enp0s8 --collect DoS-SYN-Flood  --only-src 192.168.56.10 --out own_data/syn.csv
sudo python3 02_live_ids.py --iface enp0s8 --collect SSH-Patator    --only-src 192.168.56.10 --out own_data/ssh.csv
# الترافيك الطبيعي: تصفح/ssh عادي/ping من جهاز تاني
sudo python3 02_live_ids.py --iface enp0s8 --collect BENIGN         --out own_data/benign.csv
```
(كل نوع محتاج بضع آلاف flows على الأقل.) بعدين أعد التدريب وهياخدهم تلقائي من `own_data/`.

**3) شغّل الـIDS** (على Ubuntu)
```bash
sudo python3 02_live_ids.py --iface enp0s8 --ignore 192.168.56.1
# مع حظر تلقائي:
sudo python3 02_live_ids.py --iface enp0s8 --ignore 192.168.56.1 --block
```
`--ignore`: حط فيها الـIP بتاع جهازك الأساسي/الـgateway عشان ما يتحظرش.

**4) الداشبورد** (طرفية تانية)
```bash
streamlit run 03_dashboard.py
```

**5) الهجوم** (من Kali)
```bash
chmod +x attack_scripts.sh
./attack_scripts.sh 192.168.56.20 scan    # Port scan
./attack_scripts.sh 192.168.56.20 syn     # SYN flood
./attack_scripts.sh 192.168.56.20 ssh     # SSH brute force
```
لفك الحظر: `sudo iptables -D INPUT -s 192.168.56.10 -j DROP`

## سيناريو الديمو (للفيديو)
1. اعرض نتايج المقارنة + الـConfusion Matrix.
2. شغّل الـIDS والداشبورد (فاضيين/Clean).
3. من Kali: `scan` ← Alert PortScan بـIP وMAC Kali.
4. `syn` ← Alert DoS + ارتفاع في الرسم.
5. `ssh` ← Alert Brute Force.
6. (اختياري) `--block` ← الهجوم بيقف والـIP يظهر Blocked.

## هيكل التقرير المقترح
1. Introduction & problem (IDS, why ML)
2. Dataset (CIC-IDS2017: classes, imbalance, cleaning)
3. Feature extraction + إزاي ضمنت التطابق بين التدريب واللايف
4. Models & metrics (جدول المقارنة، Macro-F1، Recall لكل كلاس، زمن الـInference)
5. System architecture (Capture → Flow table → Model → Alerts → Dashboard)
6. Lab setup & live experiments (نتايج كل هجمة، False Positives)
7. Limitations (Domain shift، التشفير، الـIDS على نفس جهاز الضحية)
8. Future work (Deep Learning، Zero-day/Anomaly detection، SIEM integration)

## ملاحظات أمان
- الهجمات للـLab بتاعك بس. ممنوع تجربها على أي شبكة مش ملكك.
- الـ`--block` بيعدّل iptables؛ حط IP جهازك في `--ignore` دايماً.

## Demo mode (تشغيل تجريبي)

`04_demo_replay.py` بيعمل **Replay**: بياخد Flows حقيقية من ملفات CIC-IDS2017 في فولدر `data/`، والموديل المدرّب (`ids_model.joblib`) هو اللي بيصنّفها، وبيكتب الـAlerts اللي الداشبورد بيعرضها.

**مهم:** ده **مش التقاط لايف من الشبكة**. الـIP والـMAC في الـAlerts أرقام مختلقة لأغراض العرض. الكشف اللايف الحقيقي هو `02_live_ids.py`.

```bash
python 04_demo_replay.py        # نافذة 1
streamlit run 03_dashboard.py   # نافذة 2
```

## Dataset (مش مرفوعة هنا)

الداتا حجمها حوالي 1GB فمش مرفوعة على GitHub. نزّل `MachineLearningCSV.zip` من الصفحة الرسمية:
https://www.unb.ca/cic/datasets/ids-2017.html
وفك الضغط وحط ملفات الـCSV في فولدر `data/`.

Citation: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

## Model (مش مرفوع هنا)

`ids_model.joblib` بيتعمل لما تشغّل `python 01_train_compare_ids.py` (الأفضل في تجربتنا: Random Forest، Macro-F1 حوالي 0.93).

## Windows (تشغيل على ويندوز)

- التدريب والداشبورد والـDemo بيشتغلوا على ويندوز عادي.
- للالتقاط اللايف على ويندوز: ثبّت **Npcap**، وشغّل cmd كـAdministrator، واعرف اسم الكارت بـ`python -c "from scapy.all import conf; print(conf.ifaces)"`، وماتستخدمش `--block` (iptables لينكس بس).
