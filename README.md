# WebShield AI - Intelligent Web Security Assessment Platform
**Department of Computer Science & Engineering | ICCS College of Engineering & Management**

> **Project Team:** Albin Wilson, Ambika Radhakrishnan, Sarangh PR, Abhi Paul  
> **Mentor:** Ms. Simi Cheriyan (Asst. Prof, CSE Dept)

---

## 1. Project Concept & The Engineering Problem

Traditional Dynamic Application Security Testing (DAST) scanners test every discovered URL against hundreds of vulnerability checks indiscriminately. 
- **The Problem:** Scanning an entire application blindly generates thousands of redundant HTTP requests, takes hours to complete, creates high server load, and generates many false positives.
- **The WebShield AI Solution:** 
  1. **Random Forest Page Classification**: Automatically analyzes HTML structure and input parameters to classify each page into archetypes (e.g., *Login*, *Register*, *Search*, *Contact*, *List*, *Information*). Only the tests relevant to that page archetype are executed!
  2. **Apriori Association Rule Mining**: Mines relationships between discovered security weaknesses (e.g., if a page lacks CSRF tokens and secure cookie flags, it prioritizes testing for Session Security issues).
  3. **Centralized Assessment Dashboard & Report Generation**: Visualizes severity distributions, risk grades (A to F), and exports formal printable security audit reports.

---

## 2. Architecture & Data Flow

```
Target URL ──> [1. Web Crawling] ──> [2. Feature Extraction]
                       │                     │
                 (Page Store D1)      (Feature Store D2)
                       │                     │
                       ▼                     ▼
              [3. Random Forest] ────> [4. Dynamic Targeted Audits]
              (Classification D3)            │
                                     (Vulnerability DB D4)
                                             │
                                             ▼
                                    [5. Apriori Association Engine]
                                             │
                                    [6. Prioritized Queue]
                                             │
                                             ▼
                                    [7. Report Generation & Web UI]
```

---

## 3. How to Run & Demonstrate the Project

### Step 1: Start the Local Vulnerable Demo Lab (Terminal 1)
To demonstrate the platform safely during your viva or project presentation, launch the built-in vulnerable test target:
```powershell
python test_lab.py
```
*Target URL:* `http://127.0.0.1:5001`

### Step 2: Start the WebShield AI Platform (Terminal 2)
In a second terminal, launch the main scanner dashboard:
```powershell
python app.py
```
*Platform URL:* `http://127.0.0.1:5000`

### Step 3: Run Your First Intelligent Scan
1. Open your browser and navigate to `http://127.0.0.1:5000`.
2. Click the quick button **"Local Demo Vulnerable Lab (Port 5001)"** or enter `http://127.0.0.1:5001`.
3. Click **"Start Scan"**.
4. Watch the real-time progress as WebShield AI crawls endpoints, runs Random Forest classification, and applies Apriori prioritization!
5. Click **"Audit Report"** to view and print the formal executive audit report.

---

## 4. Key Viva & Exam Questions (How to Answer Evaluators)

### Q1: Why did you use Random Forest instead of SVM or Naive Bayes?
> **Answer:** Random Forest is an ensemble of decision trees. Web page structural features (such as `num_password_inputs`, `has_search_keywords`, `num_textareas`, `num_forms`) are tabular, non-linear, and have complex interactions. Random Forest handles high feature variance, avoids overfitting through bagging, and provides high classification accuracy even with lightweight CPU inference.

### Q2: How does the Apriori algorithm improve scanning efficiency?
> **Answer:** Apriori identifies co-occurrence patterns in historical vulnerability data using **Support**, **Confidence**, and **Lift**. When WebShield AI detects an initial vulnerability (e.g., `Missing CSRF`), the Apriori engine triggers high-confidence associated rules (e.g., `{Missing CSRF} => {Cookie Without SameSite}`), reordering the test queue to prioritize those tests across all subsequent pages. This avoids brute-forcing tests that have zero likelihood of existing.

### Q3: Are the dynamic vulnerability tests destructive?
> **Answer:** No. WebShield AI conducts **defensive security auditing** using non-destructive audit probes (e.g., HTTP header inspection, cookie flag verification, anti-CSRF token verification, harmless canary string reflection testing, and database syntax error signature heuristics).
