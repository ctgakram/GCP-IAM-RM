"""Build the MCS project report (Word) following the BUP CSE guidelines (Feb 2026).

    report\\.venv\\Scripts\\python.exe report\\make_figures.py
    report\\.venv\\Scripts\\python.exe report\\build_report.py

Output: report/output/MCS_Project_Report.docx. Open it in Word and accept "update fields"
(or press Ctrl+A, F9) so the table of contents, lists of tables/figures and page numbers fill.

Rules for this file:
- every number in the text comes from experiments/results/ (computed below) or from a
  results README that records an observation; nothing is estimated here
- work that is not done yet is written as a <<placeholder>> (yellow in the document)
"""

from __future__ import annotations

import csv
import json
import statistics
from datetime import datetime
from itertools import combinations
from pathlib import Path

from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING

from docx_helpers import B, Report

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "experiments" / "results"
FIG = ROOT / "experiments" / "figures"
OUT = Path(__file__).resolve().parent / "output"

TITLE = ("A Context-Aware Risk Scoring Framework for Real-Time Detection and Controlled "
         "Automated Remediation of GCP IAM Misconfigurations")
AUTHORS = ["<<Student Name 1>>", "<<Student Name 2>>"]
DEGREE = "MASTERS IN CYBER SECURITY"
DEPT = "Department of Computer Science and Engineering"
DEFENCE = "<<MONTH YEAR OF DEFENCE>>"
ACCESSED = "Nov. 1, 2026"


# ============================================================== data (computed, not typed)
def rows(rel):
    with open(RES / rel, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def band(score: float) -> str:
    return "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "CRITICAL"


def kendall_tau_b(x, y) -> float:
    conc = disc = tx = ty = 0
    for i, j in combinations(range(len(x)), 2):
        dx, dy = x[i] - x[j], y[i] - y[j]
        if dx == 0 and dy == 0:
            continue
        if dx == 0:
            tx += 1
        elif dy == 0:
            ty += 1
        elif dx * dy > 0:
            conc += 1
        else:
            disc += 1
    return (conc - disc) / (((conc + disc + tx) * (conc + disc + ty)) ** 0.5)


ING = [float(r["ingestion_latency_ms"]) / 1000
       for r in rows("2026-10-08-phase2-ingestion-smoke/ingestion_latency.csv")]
ING_STATS = dict(n=len(ING), min=min(ING), med=statistics.median(ING),
                 mean=statistics.mean(ING), max=max(ING))

SCEN = rows("2026-10-08-phase5-scoring/scenario_scores.csv")
BASE = [float(r["baseline_score"]) for r in SCEN]
CTX = [float(r["context_score"]) for r in SCEN]
N_FIND = len(SCEN)
N_SCEN = len({r["scenario"] for r in SCEN})
DISTINCT_BASE = len(set(BASE))
DISTINCT_CTX = len(set(CTX))
BAND_UP = sum(1 for r in SCEN if ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(r["context_severity"])
              > ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(r["baseline_severity"]))
BAND_DOWN = sum(1 for r in SCEN if ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(r["context_severity"])
                < ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(r["baseline_severity"]))
BAND_SAME = N_FIND - BAND_UP - BAND_DOWN
TAU_BASE_CTX = kendall_tau_b(BASE, CTX)

EXP5 = rows("2026-10-08-phase5-scoring/experiment5_context_pairs.csv")
EXP5_DIFF = [float(r["difference"]) for r in EXP5]
EXP6 = rows("2026-10-08-phase5-scoring/experiment6_compound_ladder.csv")
SENS = rows("2026-10-08-phase5-scoring/sensitivity_analysis.csv")
SENS_MAX = max(float(r["max_abs_score_change"]) for r in SENS)
SENS_TAU_MIN = min(float(r["kendall_tau_vs_default"]) for r in SENS)
DET = rows("2026-10-08-phase4-rules/synthetic/detection_by_rule.csv")
DET_TP = sum(int(r["tp"]) for r in DET)
DET_FP = sum(int(r["fp"]) for r in DET)
DET_FN = sum(int(r["fn"]) for r in DET)

REM = json.loads((RES / "2026-10-29-phase9-remediation/execute-161428.json").read_text("utf-8"))
REM_DRY = json.loads((RES / "2026-10-29-phase9-remediation/dry-run-035034.json").read_text("utf-8"))
_t = {k: datetime.fromisoformat(v) for k, v in REM["timestamps"].items()}


def _d(a, b):
    return (_t[b] - _t[a]).total_seconds()


REM_STEPS = [
    ("Detection: audit-log event → finding and proposal", _d("event_time", "proposed (detected)")),
    ("Dry run: proposal → AWAITING_APPROVAL", _d("proposed (detected)", "dry_run_at")),
    ("Human approval: dry run → APPROVED", _d("dry_run_at", "approved_at")),
    ("Execution: approval → change applied", _d("approved_at", "executed_at")),
    ("Verification: change → re-read confirms secure state", _d("executed_at", "verified_at")),
]
REM_TOTAL = _d("event_time", "verified_at")
REM_MACHINE_AFTER_APPROVAL = _d("approved_at", "verified_at")


# ---------------------------------------------------------------- Phase 12 (observed)
P12 = "2026-11-28-phase12-experiments"
S12 = json.loads((RES / P12 / "summary.json").read_text("utf-8"))
L12 = rows(f"{P12}/latency_summary.csv")
SC12 = {}
for _r in rows(f"{P12}/scores.csv"):
    SC12.setdefault(_r["experiment"], _r)
REF = json.loads((RES / P12 / "refinement_summary.json").read_text("utf-8"))
REM12 = {r["step"]: r for r in rows(f"{P12}/remediation_summary.csv")}
DET12 = S12["all/detected/finding_recorded_s"]
H1 = S12["h1"]
ALERT12 = S12["alerts"]
REL12 = S12["reliability"]
EXP5_REAL_DIFF = float(SC12["exp5-production"]["risk_score"]) - float(SC12["exp5-development"]["risk_score"])
# ---------------------------------------------------------------- Phase 10 (observed)
P10 = "2026-11-29-phase10-benchmark"
LAB10 = rows(f"{P10}/lab_by_run.csv")
LAB10U = [r for r in LAB10 if r["workload"] == "unique"]
LAB10R = next(r for r in LAB10 if r["workload"] == "repeat")
LOC10 = rows(f"{P10}/local_by_size.csv")
REPLAY10 = json.loads((RES / P10 / "lab" / "replay.json").read_text("utf-8"))
LAB10BY = {int(r["size"]): r for r in LAB10U}


P13Q = "2026-11-29-phase13-detection-quality"
DETLAB = rows(f"{P13Q}/lab_detection_by_rule.csv")
DETLAB_S = json.loads((RES / P13Q / "lab_detection_summary.json").read_text("utf-8"))


def _i(v):
    return f"{int(float(v)):,}"


COST = json.loads((RES / "billing" / "cost_summary.json").read_text("utf-8"))
BILL, VOL, CD = COST["observed"]["billing"], COST["observed"]["volumes"], COST["derived"]
COST_DAYS = COST["period"]["days"]
EXP_NAMES = {"exp1": "1 Owner → test SA", "exp2": "2 Editor → test SA", "exp3": "3 Public bucket",
             "exp4": "4 SA key created", "exp5-development": "5 Public bucket, development",
             "exp5-production": "5 Public bucket, production"}


def l12(exp, phase, metric="finding_recorded_s"):
    return next(r for r in L12 if r["experiment"] == exp and r["phase"] == phase and r["metric"] == metric)


def f1(x):
    return f"{x:.1f}"


def f2(x):
    return f"{x:.2f}"


# ============================================================== references (IEEE)
def web(org, title, url):
    return f"{org}. “{title}.” {url} (accessed {ACCESSED})."


REFS = {
    "gartner": web("K. Panetta", "Is the cloud secure?” Gartner",
                   "https://www.gartner.com/smarterwithgartner/is-the-cloud-secure"),
    "csa": "Cloud Security Alliance, “Top threats to cloud computing: Pandemic eleven,” CSA, "
           "Seattle, WA, USA, Rep., Jun. 2022.",
    "ibm": "IBM Security, “Cost of a data breach report 2024,” IBM Corp., Armonk, NY, USA, "
           "Rep., 2024.",
    "nist145": "P. Mell and T. Grance, “The NIST definition of cloud computing,” Nat. Inst. "
               "Standards Technol., Gaithersburg, MD, USA, NIST SP 800-145, Sep. 2011.",
    "gcp-iam": web("Google Cloud", "IAM overview", "https://cloud.google.com/iam/docs/overview"),
    "gcp-roles": web("Google Cloud", "Roles and permissions",
                     "https://cloud.google.com/iam/docs/roles-overview"),
    "gcp-scc": web("Google Cloud", "Security Command Center overview",
                   "https://cloud.google.com/security-command-center/docs/security-command-center-overview"),
    "cvss": "Forum of Incident Response and Security Teams, “Common vulnerability scoring "
            "system v3.1: Specification document,” FIRST, Jun. 2019.",
    "nist207": "S. Rose, O. Borchert, S. Mitchell, and S. Connelly, “Zero trust architecture,” "
               "Nat. Inst. Standards Technol., Gaithersburg, MD, USA, NIST SP 800-207, Aug. 2020.",
    "gcp-auditlogs": web("Google Cloud", "Cloud Audit Logs overview",
                         "https://cloud.google.com/logging/docs/audit"),
    "gcp-cai": web("Google Cloud", "Cloud Asset Inventory overview",
                   "https://cloud.google.com/asset-inventory/docs/overview"),
    "cisgcp": "Center for Internet Security, *CIS Google Cloud Platform Foundation Benchmark*, "
              "v3.0.0. East Greenbush, NY, USA: CIS, 2024.",
    "nist53": "Joint Task Force, “Security and privacy controls for information systems and "
              "organizations,” Nat. Inst. Standards Technol., Gaithersburg, MD, USA, "
              "NIST SP 800-53 Rev. 5, Sep. 2020.",
    "csf2": "National Institute of Standards and Technology, “The NIST cybersecurity framework "
            "(CSF) 2.0,” NIST, Gaithersburg, MD, USA, NIST CSWP 29, Feb. 2024.",
    "gcp-shafindings": web("Google Cloud", "Vulnerability findings (Security Health Analytics)",
                           "https://cloud.google.com/security-command-center/docs/concepts-vulnerabilities-findings"),
    "prowler": web("Prowler", "Prowler: open cloud security platform",
                   "https://github.com/prowler-cloud/prowler"),
    "scoutsuite": web("NCC Group", "ScoutSuite: multi-cloud security auditing tool",
                      "https://github.com/nccgroup/ScoutSuite"),
    "custodian": web("Cloud Custodian", "Cloud Custodian documentation", "https://cloudcustodian.io/docs/"),
    "cook": "B. Cook, “Formal reasoning about the security of Amazon Web Services,” in *Proc. "
            "30th Int. Conf. Comput. Aided Verification (CAV)*, Oxford, U.K., 2018, pp. 38–47.",
    "zelkova": "J. Backes *et al.*, “Semantic-based automated reasoning for AWS access policies "
               "using SMT,” in *Proc. Formal Methods Comput.-Aided Des. (FMCAD)*, Austin, TX, "
               "USA, 2018, pp. 1–9.",
    "vanede": "T. van Ede, N. Khasuntsev, B. Steen, and A. Continella, “Detecting anomalous "
              "misconfigurations in AWS identity and access management policies,” in *Proc. "
              "ACM Cloud Comput. Secur. Workshop (CCSW)*, Los Angeles, CA, USA, 2022.",
    "cvss4": "Forum of Incident Response and Security Teams, “Common vulnerability scoring "
             "system version 4.0: Specification document,” FIRST, Nov. 2023.",
    "epss": "J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, and M. Roytman, “Exploit "
            "prediction scoring system (EPSS),” *Digit. Threats: Res. Pract.*, vol. 2, no. 3, "
            "2021, Art. no. 20.",
    "ssvc": "J. M. Spring, E. Hatleback, A. Householder, A. Manion, and D. Shick, “Prioritizing "
            "vulnerability response: A stakeholder-specific vulnerability categorization,” "
            "Softw. Eng. Inst., Carnegie Mellon Univ., Pittsburgh, PA, USA, White Paper, Nov. 2019.",
    "gcp-eventarc": web("Google Cloud", "Eventarc documentation", "https://cloud.google.com/eventarc/docs"),
    "gcp-pubsub": web("Google Cloud", "Handle message failures (Pub/Sub)",
                      "https://cloud.google.com/pubsub/docs/handling-failures"),
    "kleppmann": "M. Kleppmann, *Designing Data-Intensive Applications*. Sebastopol, CA, USA: "
                 "O'Reilly Media, 2017.",
    "gcp-run": web("Google Cloud", "What is Cloud Run",
                   "https://cloud.google.com/run/docs/overview/what-is-cloud-run"),
    "gcp-pap": web("Google Cloud", "Public access prevention",
                   "https://cloud.google.com/storage/docs/public-access-prevention"),
    "gcp-sakeys": web("Google Cloud", "Best practices for managing service account keys",
                      "https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys"),
    "gcp-iamcond": web("Google Cloud", "Overview of IAM Conditions",
                       "https://cloud.google.com/iam/docs/conditions-overview"),
    "gcp-iap": web("Google Cloud", "Identity-Aware Proxy overview",
                   "https://cloud.google.com/iap/docs/concepts-overview"),
    "terraform": web("HashiCorp", "Terraform documentation", "https://developer.hashicorp.com/terraform/docs"),
    "kendall": "M. G. Kendall, “A new measure of rank correlation,” *Biometrika*, vol. 30, "
               "no. 1/2, pp. 81–93, 1938.",
}


# ============================================================== special pages
def cover(r: Report):
    C = WD_ALIGN_PARAGRAPH.CENTER
    for _ in range(4):
        r.para("", spacing=WD_LINE_SPACING.SINGLE)
    r.para(TITLE, C, 16, bold=True, spacing=WD_LINE_SPACING.SINGLE, space_after=36)
    for a in AUTHORS:
        r.para(a, C, 14, spacing=WD_LINE_SPACING.SINGLE, space_after=4)
    r.para("", spacing=WD_LINE_SPACING.SINGLE, space_after=60)
    r.para(DEGREE, C, 14, spacing=WD_LINE_SPACING.SINGLE, space_after=4)
    r.para(DEPT, C, 14, spacing=WD_LINE_SPACING.SINGLE, space_after=4)
    r.para("BANGLADESH UNIVERSITY OF PROFESSIONALS", C, 14, spacing=WD_LINE_SPACING.SINGLE,
           space_after=4)
    r.para(DEFENCE, C, 14, spacing=WD_LINE_SPACING.SINGLE)
    r.page_break()  # blank page (item 2 of the arrangement)
    r.para("", spacing=WD_LINE_SPACING.SINGLE)


def title_page(r: Report):
    C = WD_ALIGN_PARAGRAPH.CENTER
    S = WD_LINE_SPACING.SINGLE
    for _ in range(3):
        r.para("", spacing=S)
    r.para(TITLE, C, 12, bold=True, spacing=S, space_after=24)
    r.para("by", C, 12, spacing=S, space_after=24)
    for a in AUTHORS:
        r.para(a, C, 12, spacing=S, space_after=2)
    r.para("", spacing=S, space_after=48)
    r.para(DEGREE, C, 12, spacing=S, space_after=36)
    r.para("<<BUP logo: insert the university crest here>>", C, 12, spacing=S, space_after=48)
    r.para(DEPT, C, 12, spacing=S, space_after=6)
    r.para("BANGLADESH UNIVERSITY OF PROFESSIONALS", C, 12, spacing=S, space_after=6)
    r.para(DEFENCE, C, 12, spacing=S)


def approval(r: Report):
    r.heading("APPROVAL", 1)
    r.para(f"The project titled “{TITLE}” submitted by {AUTHORS[0]}, Roll No <<Roll No>>, "
           f"Session <<Session>>, and {AUTHORS[1]}, Roll No <<Roll No>>, Session <<Session>>, "
           "has been accepted as satisfactory in partial fulfilment of the requirement for the "
           f"degree of Masters in Cyber Security on <<date>>.")
    r.para("BOARD OF EXAMINERS", WD_ALIGN_PARAGRAPH.CENTER, bold=True)
    members = [("Name of the Supervisor", "Chairman"), ("Name of the Chairman", "Member (Ex-officio)"),
               ("Name of the Internal Member", "Member"), ("Name of the Internal Member", "Member"),
               ("Name of the External Member", "Member")]
    for i, (who, role) in enumerate(members, 1):
        p = r.para(f"{i}.\t(Signature)\t\n\t<<{who}>>\t{role}\n\t<<Designation & Address>>",
                   WD_ALIGN_PARAGRAPH.LEFT, spacing=WD_LINE_SPACING.SINGLE, space_after=18)
        from docx.enum.text import WD_TAB_ALIGNMENT
        from docx.shared import Cm
        p.paragraph_format.tab_stops.add_tab_stop(Cm(0.8))
        p.paragraph_format.tab_stops.add_tab_stop(Cm(15), WD_TAB_ALIGNMENT.RIGHT)


def declaration(r: Report):
    r.heading("DECLARATION", 1)
    r.para("We hereby declare that this report is our original work and it has been written by "
           "us in its entirety. We have duly acknowledged all the sources of information which "
           "have been used in the report. The report (fully or partially) has not been "
           "submitted for any degree or diploma in any university or institute previously.")
    R = WD_ALIGN_PARAGRAPH.RIGHT
    for a in AUTHORS:
        r.para("", spacing=WD_LINE_SPACING.SINGLE, space_after=24)
        r.para("______________________________", R, spacing=WD_LINE_SPACING.SINGLE, space_after=0)
        for line in (a, "ID: <<ID>>", DEPT, "Faculty of Science and Technology",
                     "Bangladesh University of Professionals", "<<Date>>"):
            r.para(line, R, spacing=WD_LINE_SPACING.SINGLE, space_after=0)


def dedication(r: Report):
    r.heading("DEDICATION", 1)
    for _ in range(4):
        r.para("", spacing=WD_LINE_SPACING.SINGLE)
    r.para("<<Dedication: to be written by the authors>>", WD_ALIGN_PARAGRAPH.CENTER, italic=True)


def acknowledgement(r: Report):
    r.heading("ACKNOWLEDGEMENT", 1)
    r.para("We would like to express our sincere gratitude to our supervisor, <<supervisor name "
           "and designation>>, for the guidance, critical feedback and encouragement provided "
           "throughout this project. We are also thankful to the faculty members of the "
           "Department of Computer Science and Engineering, Bangladesh University of "
           "Professionals, for the knowledge and support we received during the Masters in "
           "Cyber Security programme.")
    r.para("<<Personal acknowledgements of the authors: family, colleagues, employers>>")


ABSTRACT = (
    "Misconfigured identity and access management (IAM) is a frequent cause of cloud security "
    "incidents, yet rule-based monitors usually assign each violation a fixed severity. This "
    "project designs and implements an event-driven monitoring platform for Google "
    "Cloud that detects ten IAM and configuration risks, scores each finding with an "
    "explainable context-aware 0–100 model of six weighted factors, alerts, and supports "
    f"approval-gated remediation. In a laboratory project, {DET12['n']} real misconfigurations were detected a "
    f"median of {DET12['median']:.1f} s (p95 {DET12['p95']:.1f} s) after the audit-log event, "
    f"against an expected {H1['periodic_expected_s'] / 60:.0f} minutes for hourly inspection, and "
    f"{S12['remediation']['verified']} controlled remediations reached a verified secure state "
    f"in a median of {float(REM12['event -> verified secure state']['median']):.1f} s. Compared "
    f"with a static severity baseline, the context-aware model produced {DISTINCT_CTX} instead of "
    f"{DISTINCT_BASE} distinct scores for {N_FIND} labelled findings and separated an identical "
    f"violation by {EXP5_REAL_DIFF:.0f} points between real development and production buckets. "
    f"Operating cost was USD {BILL['usage_cost_usd']:.2f} over {COST_DAYS} days, offset by "
    "credits."
)


def abstract(r: Report):
    r.heading("ABSTRACT", 1)
    r.para(ABSTRACT)
    r.para("**Keywords:** cloud security, Google Cloud, identity and access management, "
           "misconfiguration detection, context-aware risk scoring, automated remediation")


def toc_page(r: Report):
    r.heading("TABLE OF CONTENTS", 1)
    r.toc('TOC \\o "1-3" \\h \\z \\u', "Right-click here and choose Update Field to build the "
          "table of contents.")


def lot_page(r: Report):
    r.heading("LIST OF TABLES", 1)
    r.toc('TOC \\h \\z \\t "Table Caption,1"', "Right-click and choose Update Field.")


def lof_page(r: Report):
    r.heading("LIST OF FIGURES", 1)
    r.toc('TOC \\h \\z \\t "Figure Caption,1"', "Right-click and choose Update Field.")


ABBREV = [
    ("API", "Application Programming Interface"), ("BQ", "BigQuery"),
    ("CAI", "Cloud Asset Inventory"), ("CIS", "Center for Internet Security"),
    ("CSF", "Cybersecurity Framework (NIST)"),
    ("CSPM", "Cloud Security Posture Management"),
    ("CNAPP", "Cloud-Native Application Protection Platform"),
    ("CVSS", "Common Vulnerability Scoring System"),
    ("DLQ", "Dead-Letter Queue (topic)"), ("FN", "False Negative"), ("FP", "False Positive"),
    ("GCP", "Google Cloud Platform"), ("IaC", "Infrastructure as Code"),
    ("IAM", "Identity and Access Management"), ("IAP", "Identity-Aware Proxy"),
    ("JWT", "JSON Web Token"), ("NIST", "National Institute of Standards and Technology"),
    ("OIDC", "OpenID Connect"), ("PAP", "Public Access Prevention (Cloud Storage)"),
    ("RQ", "Research Question"), ("SA", "Service Account"),
    ("SCC", "Security Command Center"), ("SMTP", "Simple Mail Transfer Protocol"),
    ("SOAR", "Security Orchestration, Automation and Response"), ("TP", "True Positive"),
    ("TTL", "Time To Live"), ("UTC", "Coordinated Universal Time"),
]


def abbrev_page(r: Report):
    r.heading("LIST OF ABBREVIATIONS", 1)
    from docx.shared import Cm
    for a, full in ABBREV:
        p = r.para(f"{a}\t{full}", WD_ALIGN_PARAGRAPH.LEFT, spacing=WD_LINE_SPACING.SINGLE,
                   space_after=10)
        p.paragraph_format.tab_stops.add_tab_stop(Cm(3))


def raw(fn):
    return B("raw", fn)


# ============================================================== chapters
def ch1():
    return [
        B("section", "main", 1),
        B("chapter", "Introduction"),
        B("h2", "Background"),
        B("p", "Public cloud platforms let organisations create, change and expose infrastructure "
               "through APIs within seconds [@nist145]. The same agility makes security depend on "
               "configuration: who may do what on which resource is decided by identity and access "
               "management (IAM) policies that any sufficiently privileged administrator, pipeline "
               "or automation can change at any time [@gcp-iam]. Industry analyses have repeatedly "
               "named misconfiguration and inadequate identity and access control among the top "
               "threats to cloud computing [@csa], and Gartner predicted that through 2025 the "
               "large majority of cloud security failures would be the customer's fault rather than "
               "the provider's [@gartner]. Breaches that start from cloud misconfiguration are also "
               "costly [@ibm]."),
        B("p", "On Google Cloud Platform (GCP), a single `SetIamPolicy` call can grant the basic "
               "Owner or Editor role on a whole project, make a Cloud Storage bucket readable by "
               "`allUsers`, or give a privileged role to an identity outside the organisation "
               "[@gcp-roles]. Google offers Security Command Center (SCC) as a broad security and "
               "risk platform for such problems [@gcp-scc]. Smaller teams, however, often need a "
               "focused, low-cost way to watch a defined set of high-impact misconfigurations, to "
               "understand which findings matter most in *their* context, and to fix the most "
               "dangerous ones quickly and safely."),
        B("h2", "Motivation"),
        B("p", "Most rule-based monitors attach a fixed severity to each rule. A public bucket is "
               "always \"high\", whether it holds test files in a development project or customer "
               "data in production; an Editor grant is always \"high\", whether it goes to an "
               "internal automation account or an unknown external user. Fixed severities are easy "
               "to explain but give poor prioritisation when an analyst has more findings than "
               "time. Vulnerability management has met the same problem: the CVSS specification "
               "itself recommends combining its base score with environmental context [@cvss]. "
               "This project transfers that idea to cloud IAM misconfigurations and studies it "
               "experimentally."),
        B("p", "A second motivation is response time. Detection is only useful if the dangerous "
               "state is removed quickly, but automatic changes to IAM can themselves cause outages "
               "or be abused. Remediation therefore has to be *controlled*: limited to predefined "
               "actions, gated by policy and human approval, verified after execution and fully "
               "audited, in line with zero-trust principles of least privilege and explicit "
               "verification [@nist207]."),
        B("h2", "Problem Statement"),
        B("p", "Given a GCP project in which administrators and automation change IAM and resource "
               "configuration through APIs, the problem addressed is how to (i) detect a defined "
               "set of high-impact IAM and configuration misconfigurations in near real time, (ii) "
               "prioritise each detection with a risk score that reflects its context rather than "
               "only the rule that fired, (iii) explain that score, and (iv) remove selected "
               "misconfigurations through a tightly controlled remediation workflow, all with low "
               "operational overhead. The research questions derived from this statement are "
               "formalised in Chapter 3."),
        B("h2", "Objectives"),
        B("numbered", [
            "Design and implement a lightweight, serverless, event-driven monitoring pipeline for "
            "a GCP project, based on Cloud Audit Logs, Eventarc, Cloud Run and Pub/Sub, "
            "complemented by a Cloud Asset Inventory current-state scan.",
            "Implement ten security rules for IAM, service-account, storage and network "
            "misconfigurations, mapped to CIS, NIST SP 800-53 and NIST CSF 2.0 controls.",
            "Define a context-aware 0–100 risk-scoring model with configurable weights and a "
            "per-finding explanation, and compare it with a static severity baseline.",
            "Provide visibility through a REST API and a web dashboard, and alerting by email, "
            "Slack or log with storm prevention.",
            "Implement controlled remediation for an allowlisted case with dry run, mandatory "
            "approval, execution, verification and an audit trail.",
            "Evaluate the platform experimentally in a dedicated laboratory project and report "
            "only measured or explicitly computed results.",
        ]),
        B("h2", "Scope"),
        B("p", "The platform is a focused research prototype for one dedicated laboratory GCP "
               "project. It covers ten rules (Owner and Editor grants, broad administrative "
               "scope, privileged roles for external principals or service accounts, old and "
               "unexpected service-account keys, public and sensitive bucket exposure, and "
               "firewall rules open to the internet). It is **not** a replacement for Security "
               "Command Center or a general cloud security posture management (CSPM) or "
               "cloud-native application protection (CNAPP) product, and no claim of superiority "
               "over such products is made."),
        B("h2", "Contributions"),
        B("bullets", [
            "**Context-aware risk model ctx-1.0** (primary contribution): six weighted context "
            "components, configurable in YAML, with a plain-language explanation and top-three "
            "contributors for every finding, evaluated against a static baseline.",
            "A reproducible, GCP-native reference implementation (four Cloud Run services, "
            "Terraform-managed) that measures detection, alert and remediation timestamps at "
            "every stage.",
            "An empirical observation that provider-created defaults (default firewall rules and "
            "the default compute service account's Editor role) generate no audit-log entry, and "
            "a hybrid event-plus-inventory design that closes this blind spot.",
            "A controlled remediation design in which the event never chooses the action, the "
            "only write permission is restricted by an IAM condition, and human approval cannot be "
            "configured away.",
        ]),
        B("h2", "Organisation of the Report"),
        B("p", "Chapter 2 reviews related work. Chapter 3 defines the problem, research questions "
               "and hypotheses. Chapter 4 presents the architecture and Chapter 5 the risk-scoring "
               "methodology. Chapter 6 describes the implementation, Chapter 7 the experimental "
               "setup and Chapter 8 the results. Chapter 9 discusses limitations and Chapter 10 "
               "concludes with future work."),
    ]


def ch2():
    return [
        B("section", "main", None),
        B("chapter", "Literature Review"),
        B("h2", "Identity and Access Management in Google Cloud"),
        B("p", "GCP IAM grants *roles*, which are collections of permissions, to *principals* "
               "(users, groups, service accounts, domains and the special identifiers `allUsers` "
               "and `allAuthenticatedUsers`) on a resource in the hierarchy of organisation, "
               "folders, projects and individual resources; policies are inherited downwards "
               "[@gcp-iam]. Three kinds of roles exist: the *basic* roles Owner, Editor and "
               "Viewer, which span almost all services; *predefined* roles maintained by Google; "
               "and *custom* roles [@gcp-roles]. Google advises against basic roles in production "
               "because of their breadth. Service accounts are non-human identities whose "
               "user-managed keys are long-lived credentials that can leak, so key creation and "
               "key age are security-relevant [@gcp-sakeys]. IAM Conditions allow a binding to "
               "apply only when an attribute-based expression, such as a resource-name prefix, is "
               "true [@gcp-iamcond]; this project uses them to confine its only write permission."),
        B("h2", "Telemetry for Configuration Monitoring"),
        B("p", "Cloud Audit Logs record *Admin Activity* (always on, configuration changes), "
               "*Data Access* (optional, high volume) and *System Event* logs [@gcp-auditlogs]. "
               "Eventarc can route Admin Activity entries for selected service and method names to "
               "a Cloud Run service as CloudEvents within seconds [@gcp-eventarc]. Cloud Asset "
               "Inventory (CAI) complements change logs with snapshots of current resource "
               "metadata and IAM policies [@gcp-cai]. Event-driven designs give low latency but see "
               "only what is logged; snapshot designs see current state but only as often as they "
               "run. Chapter 8 reports an observed gap that motivates using both."),
        B("h2", "Security Benchmarks and Control Frameworks"),
        B("p", "The CIS Google Cloud Platform Foundation Benchmark gives prescriptive "
               "recommendations, for example on corporate-only identities, service-account keys, "
               "public buckets and SSH/RDP exposure [@cisgcp]. NIST SP 800-53 Rev. 5 provides the "
               "control catalogue (e.g. AC-3 access enforcement, AC-6 least privilege, SC-7 "
               "boundary protection) [@nist53], and NIST CSF 2.0 organises outcomes such as "
               "PR.AA (identity management, authentication and access control) and PR.DS (data "
               "security) [@csf2]. Google publishes the mapping of its Security Health Analytics "
               "detectors to CIS controls [@gcp-shafindings]; this project took CIS identifiers "
               "only from that published mapping to avoid inventing control numbers."),
        B("h2", "Cloud Security Posture Management Tools"),
        B("p", "Security Command Center is Google's native platform; its Security Health "
               "Analytics detectors cover many of the misconfigurations studied here, alongside "
               "threat detection and posture features [@gcp-scc]. Open-source tools such as "
               "Prowler [@prowler] and ScoutSuite [@scoutsuite] audit cloud accounts against "
               "benchmark checks, typically as scheduled or on-demand scans. Cloud Custodian "
               "expresses resource policies in YAML and can run them in event-driven mode with "
               "automatic actions [@custodian]. These tools mainly report a per-check severity; "
               "they are not designed around a contextual risk score with an explanation, which is "
               "the focus of this work."),
        B("h2", "Formal and Anomaly-Based Analysis of Access Policies"),
        B("p", "Research on access-policy analysis has largely targeted Amazon Web Services. "
               "Automated reasoning based on SMT solvers can prove properties such as \"this bucket "
               "is not publicly accessible\" over policy semantics [@cook], [@zelkova]. Van Ede "
               "*et al.* detect anomalous IAM policy configurations by learning from the "
               "configurations present in an environment rather than from fixed rules [@vanede]. "
               "These approaches improve the *detection* question; the present work instead "
               "studies *prioritisation* and controlled *response* for a small, explicit rule set."),
        B("h2", "Risk Scoring and Prioritisation"),
        B("p", "The Common Vulnerability Scoring System rates the technical severity of software "
               "vulnerabilities on a 0–10 scale and defines environmental metrics so that "
               "organisations can adapt the score to their context [@cvss], [@cvss4]. The Exploit "
               "Prediction Scoring System estimates the probability of exploitation from data "
               "[@epss], and Stakeholder-Specific Vulnerability Categorization replaces a numeric "
               "score with decision trees that include mission and exposure context [@ssvc]. "
               "Common to these efforts is the observation that a fixed, context-free severity is "
               "a poor sole basis for prioritisation. No comparable, openly specified scheme was "
               "found for cloud IAM misconfiguration findings; the model in Chapter 5 is a "
               "transparent weighted-sum design in this spirit, deliberately simple enough to be "
               "explained per finding and examined with sensitivity analysis."),
        B("h2", "Event-Driven Processing and Controlled Automation"),
        B("p", "Pub/Sub offers at-least-once delivery with retry and dead-letter topics "
               "[@gcp-pubsub]; consumers must therefore be idempotent, a standard requirement of "
               "reliable data-intensive systems [@kleppmann]. Serverless Cloud Run services scale "
               "to zero when idle, which suits bursty security events and keeps idle cost low at "
               "the price of occasional cold starts [@gcp-run]. Automated remediation tools range "
               "from alert-only to automatic reversion [@custodian]; the design question is how to "
               "gain speed without letting an attacker or an error trigger arbitrary changes, which "
               "zero-trust guidance answers with least privilege and explicit verification "
               "[@nist207]."),
        B("h2", "Research Gap"),
        B("p", "Existing tools detect the selected misconfigurations well, but typically assign "
               "fixed severities, and published policy-analysis research focuses on detection "
               "rather than prioritisation. There is little openly specified and experimentally "
               "examined work on (i) context-aware, explainable risk scores for cloud IAM "
               "findings, measured against a static baseline, combined with (ii) measured "
               "end-to-end latency from configuration change to finding and (iii) "
               "approval-gated, verified remediation on GCP. This project addresses that gap as a "
               "focused prototype."),
        B("p", "<<Authors: extend this chapter with further peer-reviewed sources found through "
               "IEEE Xplore / ACM DL (e.g. cloud misconfiguration studies, IAM risk, SOAR "
               "evaluation) and verify every reference entry against the original publication.>>"),
    ]


def ch3():
    return [
        B("section", "main", None),
        B("chapter", "Problem Definition and Research Questions"),
        B("h2", "Problem Definition"),
        B("p", "Let a monitored project emit configuration events *e* (an audit-log entry or an "
               "inventory snapshot) at time *t*(e). A rule set *R* maps an event to zero or more "
               "rule matches; each match becomes a finding *f* with context *x*(f) describing the "
               "privilege involved, the exposure created, the asset's sensitivity and environment, "
               "the scope of the grant, the identity type and additional signals. A scoring "
               "function *S* maps *x*(f) to [0, 100]. The goals are a short delay between *t*(e) "
               "and the creation of *f*, an *S* that orders findings more usefully than the static "
               "severity of the rule, and a remediation path that reduces the time until the "
               "resource is verifiably secure without allowing unsafe automatic changes."),
        B("h2", "Research Questions"),
        B("table", "rq", "Research questions",
          ["ID", "Question"],
          [["RQ1", "Can an event-driven GCP monitoring architecture detect selected IAM / "
                   "configuration misconfigurations with low detection latency?"],
           ["RQ2", "Does contextual risk scoring differentiate the security significance of similar "
                   "IAM violations applied to different asset contexts?"],
           ["RQ3", "Can controlled automated remediation reduce response latency for predefined "
                   "high-risk configurations?"],
           ["RQ4", "What operational cost is associated with the proposed lightweight monitoring "
                   "architecture under laboratory workloads?"]],
          widths=[1.5, 13.5]),
        B("h2", "Hypotheses"),
        B("p", "The following hypotheses are tested, not assumed; Chapter 8 states for each "
               "whether the current evidence supports it."),
        B("bullets", [
            "**H1:** The event-driven architecture detects selected configuration changes "
            "substantially faster than a periodic inspection baseline.",
            "**H2:** The context-aware scoring model produces more differentiated risk "
            "prioritisation than a static rule-severity model.",
            "**H3:** Controlled automated remediation reduces response latency for selected "
            "remediation scenarios.",
        ]),
        B("h2", "Variables and Metrics"),
        B("table", "metrics", "Experimental variables and metrics",
          ["Question", "Independent variable", "Metric(s)"],
          [["RQ1 / H1", "Change type; detection path (audit log vs inventory scan)",
            "Latency event → ingestion → finding (min, median, mean, p95, max); TP, FP, FN, "
            "precision, recall, F1"],
           ["RQ2 / H2", "Scoring model (static vs ctx-1.0); asset context; weights",
            "Distinct scores, band changes, score difference per context pair, Kendall's τ "
            "under weight changes"],
           ["RQ3 / H3", "Remediation mode (dry run vs execute)",
            "Detection, dry-run, approval, execution and verification time; outcome"],
           ["RQ4", "Event volume", "Cost per month, per 1,000 events and per finding (observed / "
                                   "estimated / assumed kept separate)"]],
          widths=[2.2, 5.3, 7.5]),
        B("h2", "Research Principles"),
        B("p", "Three principles governed the work. First, *no fabricated results*: every number "
               "reported is either observed in the laboratory project or computed by a script from "
               "recorded inputs, and its status is stated. Second, *no premature validation "
               "claims*: the risk model's weights are expert judgement and are examined, not "
               "validated. Third, *safety by default*: remediation is disabled and in dry-run mode "
               "unless explicitly enabled for an experiment, and only purpose-built test resources "
               "can be changed."),
    ]


def ch4():
    return [
        B("section", "main", None),
        B("chapter", "Proposed Architecture"),
        B("h2", "Design Goals"),
        B("bullets", [
            "**GCP-native and serverless:** managed services only (Cloud Run, Pub/Sub, Firestore, "
            "BigQuery, Eventarc); no virtual machines, Kubernetes or message brokers to operate.",
            "**Low latency:** react to the audit-log entry of a change rather than polling.",
            "**Correctness under at-least-once delivery:** idempotent processing and deduplication.",
            "**Least privilege:** one service account per component; only the remediation service "
            "can change anything, and only on allowlisted test resources.",
            "**Measurability:** timestamps at every stage so that RQ1 and RQ3 can be answered.",
        ]),
        B("h2", "High-Level Architecture"),
        B("p", "{fig:arch} shows the components. A change made through a GCP API produces an Admin "
               "Activity audit-log entry. Ten Eventarc triggers, filtered by service and method "
               "name, deliver matching entries to the **ingestion** service, which validates them, "
               "normalises them into a single `NormalizedSecurityEvent` schema, stamps the receive "
               "time and publishes to the Pub/Sub topic `security-events`. The **analyzer** "
               "receives messages through an authenticated push subscription, deduplicates them, "
               "enriches them with context, runs the rules, scores each match, persists findings, "
               "raises alerts and proposes remediations. An hourly Cloud Scheduler job triggers a "
               "Cloud Asset Inventory scan whose snapshots enter the same pipeline. The "
               "**remediation** service executes approved actions, and the **API** and **dashboard** "
               "provide visibility."),
        B("figure", "arch", "High-level architecture of the monitoring platform",
          FIG / "fig_architecture.png"),
        B("h2", "Event Flow and Detection Sources"),
        B("table", "triggers", "Audit-log methods routed by Eventarc",
          ["Service", "Method(s)", "Used by"],
          [["cloudresourcemanager", "`SetIamPolicy`", "IAM-001 … IAM-005"],
           ["iam", "`CreateServiceAccount`, `SetIAMPolicy`, `CreateServiceAccountKey`",
            "SA-002, IAM rules on service accounts"],
           ["storage", "`storage.setIamPermissions`, `storage.buckets.update`",
            "STORAGE-001, STORAGE-002"],
           ["compute", "`v1.compute.firewalls.insert / patch / update / delete`",
            "NET-001 (delete resolves)"]],
          widths=[3.2, 7.3, 4.5]),
        B("p", "Events from all sources (`AUDIT_LOG`, `ASSET_INVENTORY`, `SYNTHETIC`) share one "
               "schema, so the rules and the risk model cannot tell a synthetic experiment event "
               "from a real one; findings carry a `synthetic` flag so that the two are never "
               "confused in the dashboard or in alerts."),
        B("h2", "Reliability and Idempotency"),
        B("p", "Pub/Sub delivers at least once [@gcp-pubsub], and the laboratory observed "
               "Eventarc delivering the same audit entry twice (Chapter 8). The analyzer therefore "
               "claims each event identifier in Firestore with a lease before processing: a "
               "concurrent duplicate receives HTTP 409 and is retried, and a completed one is "
               "acknowledged as a duplicate. Processed-event records expire after 30 days through "
               "a Firestore TTL policy. Malformed messages are rejected with HTTP 400 and, after "
               "five delivery attempts, moved to a dead-letter topic. Finding upserts and "
               "lifecycle transitions are transactional and idempotent."),
        B("h2", "Data Architecture"),
        B("table", "stores", "Data stores",
          ["Store", "Contents", "Purpose"],
          [["Firestore", "findings, assets, processed events (TTL), alerts, remediations",
            "Low-latency current state for the API and dashboard"],
           ["BigQuery dataset `security_monitor`", "events, findings_history, risk_history, "
            "alert_history, remediation_history (date-partitioned, with expiry)",
            "Append-only history for analytics and experiment evaluation"]],
          widths=[3.6, 6.4, 5.0]),
        B("h2", "Trust Boundaries and Service Identities"),
        B("p", "Ingestion, analyzer and remediation use internal ingress and accept only "
               "IAM-authenticated callers: the Eventarc trigger identity for ingestion, and a "
               "dedicated push identity (OIDC token) for the analyzer and remediation "
               "subscriptions. Each service runs as its own service account ({tbl:iam}). No "
               "component holds the Owner or Editor role and no service-account key exists; "
               "services authenticate through the Cloud Run metadata server."),
        B("table", "iam", "Service identities and their permissions (summary)",
          ["Identity", "Key permissions", "Scope"],
          [["secmon-ingestion", "Pub/Sub publisher", "topic `security-events`"],
           ["secmon-analyzer", "Firestore user; Cloud Asset viewer; security reviewer "
            "(read-only); BigQuery data editor; custom bucket-metadata reader",
            "project / dataset; read-only on IAM"],
           ["secmon-api", "Firestore user; BigQuery viewer and job user; publisher on "
            "`remediation-requests`", "project / dataset / topic"],
           ["secmon-remediation", "custom `secmonBucketIamRemediator` (bucket get, getIamPolicy, "
            "setIamPolicy); Firestore user; BigQuery data editor",
            "**IAM condition: buckets named `secmon-remtest-*` only**"],
           ["secmon-eventarc / secmon-push / secmon-scheduler", "Cloud Run invoker",
            "one target service each"]],
          widths=[3.6, 7.0, 4.4]),
        B("h2", "Controlled Remediation Design"),
        B("p", "Remediation follows the chain event → rule → finding → risk threshold → "
               "remediation policy → allowlist → human approval → predefined action → "
               "verification. Two design decisions make the chain safe. First, *the event never "
               "chooses the action*: actions are looked up by rule identifier in a policy file, "
               "and their parameters come from the stored finding and are re-validated against the "
               "live resource. Second, *defence in depth on scope*: a resource must match the "
               "allowlist pattern, carry a specific label on the live resource, and fall inside the "
               "IAM condition of the only write role, so that a policy mistake cannot widen the "
               "blast radius. {fig:remflow} shows the remediation state machine."),
        B("figure", "remflow", "Remediation record states (FAILED is also possible from "
                               "EXECUTING)", FIG / "fig_remediation_flow.png"),
    ]


def ch5():
    w = [("Privilege severity", "0.30", "How powerful is the access involved?"),
         ("Exposure severity", "0.20", "How broadly reachable does the resource become?"),
         ("Asset sensitivity", "0.20", "How valuable is the resource, in which environment?"),
         ("Scope severity", "0.15", "How much does the grant or setting cover?"),
         ("Identity risk", "0.10", "How risky is the identity type receiving access?"),
         ("Contextual factor", "0.05", "Do other reliable signals raise the risk?")]
    return [
        B("section", "main", None),
        B("chapter", "Risk Scoring Methodology"),
        B("h2", "Two Models"),
        B("p", "Each finding receives two scores. The **baseline** maps the static severity of "
               "the rule to a fixed value (LOW 15, MEDIUM 40, HIGH 65, CRITICAL 90), representing "
               "the conventional fixed-severity approach. The **context-aware** model, version "
               "`ctx-1.0`, is the contribution under study. Both scores are classified with the "
               "same configurable bands: Low < 25 ≤ Medium < 50 ≤ High < 75 ≤ Critical."),
        B("h2", "Context-Aware Score"),
        B("p", "The score is a weighted sum of six components, each on a 0–100 scale:"),
        B("eq", "score", "RiskScore = Σᵢ wᵢ · cᵢ,   cᵢ ∈ [0, 100],   Σᵢ wᵢ = 1"),
        B("p", "The weights ({tbl:weights}) are validated when the model is loaded (all six "
               "present, non-negative, summing to 1) and the result is rounded to one decimal. "
               "Because the weights sum to one, the score stays in [0, 100] and every component's "
               "contribution wᵢ · cᵢ is directly readable as points of the final score."),
        B("table", "weights", "Components and weights of ctx-1.0",
          ["Component cᵢ", "Weight wᵢ", "Question answered"], [list(x) for x in w],
          widths=[4.0, 2.2, 8.8]),
        B("h2", "Component Scales"),
        B("table", "scales", "Component scales as configured in ctx-1.0",
          ["Component", "Values"],
          [["Privilege", "Owner 100; projectIamAdmin, securityAdmin 95; serviceAccountTokenCreator "
                         "90; Editor, serviceAccountKeyAdmin 85; serviceAccountUser, "
                         "workloadIdentityUser 80; storage.admin 75; other admin roles 75; "
                         "objectAdmin 60; objectCreator 45; objectViewer 35; legacyBucketReader 25; "
                         "Viewer 20; other roles 40. Non-role rules: SA-001/SA-002 60, NET-001 70"],
           ["Exposure", "allUsers 100; allAuthenticatedUsers 90; external principal 70; internal "
                        "domain 50; internal 20; bucket convenience members 10; new key 60; old "
                        "key 60 + 40 × (age − limit) / limit, capped at 100; firewall: all ports "
                        "100, forbidden port 90"],
           ["Asset sensitivity", "sensitivity (critical 100, high 80, medium 50, low 20, unknown "
                                 "50) × environment factor (production 1.0, staging 0.8, lab 0.6, "
                                 "development 0.5, unknown 0.9); sensitive data floored at 90"],
           ["Scope", "organisation 100; folder 90; project 80; service account 50; bucket 40; "
                     "firewall rule for all instances 90, targeted 60; unknown 50"],
           ["Identity", "public 100; external user 85; external service account 80; external "
                        "group/domain 75; internal service account 50; internal group 40; internal "
                        "user 30; convenience 10; unknown 60"],
           ["Contextual", "base 20; +40 if the change was made by an external identity; +40 if the "
                          "same principal triggered another rule in the same event; cap 100"]],
          widths=[3.0, 12.0]),
        B("p", "The contextual factor deliberately uses only two signals that are reliably "
               "available. Time-of-day, first-time-actor or anomaly signals were excluded because "
               "the laboratory has no baseline of normal behaviour from which to derive them."),
        B("h2", "Context Enrichment"),
        B("p", "Asset sensitivity and environment come, in order of precedence, from live resource "
               "labels, the first matching rule of an asset-classification file (e.g. name patterns "
               "such as `*-dev-*` or `*-test`) and defaults. Identity type comes from an "
               "internal-identity list (project service accounts, Google service agents and named "
               "team accounts); every other principal is external. For buckets, the analyzer also "
               "reads the live bucket's labels, public access prevention setting and IAM policy "
               "through a read-only custom role [@gcp-pap]; a public grant on a bucket with public "
               "access prevention enforced has no effect and is not reported."),
        B("h2", "Explanation"),
        B("p", "For every finding the model stores each component's value, weight, contribution "
               "and a plain-language reason, together with the three largest contributors. The "
               "dashboard shows this as \"Why this score?\". {tbl:worked} shows the worked "
               "example that is also a unit test of the implementation."),
        B("table", "worked", "Worked example: an external user is granted Owner on a production "
                             "project by an external administrator (rules IAM-001 and IAM-004)",
          ["Component", "Value", "Reason", "× weight", "Points"],
          [["Privilege", "100", "roles/owner", "0.30", "30.0"],
           ["Exposure", "70", "external principal", "0.20", "14.0"],
           ["Asset sensitivity", "80", "project, high sensitivity, production (80 × 1.0)", "0.20", "16.0"],
           ["Scope", "80", "whole project", "0.15", "12.0"],
           ["Identity", "85", "external user", "0.10", "8.5"],
           ["Contextual", "100", "external actor (+40), compound with IAM-004 (+40)", "0.05", "5.0"],
           ["**Risk score**", "", "", "", "**85.5 → CRITICAL**"]],
          widths=[3.0, 1.4, 6.6, 1.6, 2.4]),
        B("p", "The baseline for IAM-001 is 65 (HIGH) regardless of who receives the role or on "
               "which project."),
        B("h2", "Evaluation Method for the Model"),
        B("p", "Because no ground-truth risk values exist for configuration findings, the model "
               "is evaluated by its *behaviour* on labelled scenarios rather than by accuracy: (i) "
               "differentiation (number of distinct scores and band changes versus the baseline), "
               "(ii) Experiment 5, the same violation in a development and a production context, "
               "(iii) Experiment 6, a ladder that adds one risk factor at a time, and (iv) a "
               "one-at-a-time weight sensitivity analysis in which each weight is multiplied by "
               "0.5 and 1.5, the weights are renormalised, and the ranking is compared with the "
               "default by Kendall's τ [@kendall]. The weights themselves are expert judgement; "
               "the analysis shows how robust conclusions are to them, not that they are correct."),
    ]


def ch6():
    return [
        B("section", "main", None),
        B("chapter", "System Implementation"),
        B("h2", "Technology Stack"),
        B("table", "stack", "Technology stack",
          ["Layer", "Technology"],
          [["Backend services", "Python 3.12, FastAPI, Pydantic v2 (four services: ingestion, "
                                "analyzer, api, remediation)"],
           ["Frontend", "Next.js 15 (App Router), TypeScript, React, Tailwind CSS, Recharts"],
           ["Event pipeline", "Cloud Audit Logs, Eventarc, Cloud Run, Pub/Sub, Cloud Asset "
                              "Inventory, Cloud Scheduler"],
           ["Storage", "Firestore (native mode), BigQuery"],
           ["Secrets / auth", "Secret Manager (alert channel secrets); Identity-Aware Proxy "
                              "JWT verification for users [@gcp-iap]"],
           ["Infrastructure", "Terraform with the hashicorp/google provider 8.6.0 [@terraform]; "
                              "Artifact Registry; Cloud Build"],
           ["Local development", "Pub/Sub and Firestore emulators, synthetic event generator"]],
          widths=[3.5, 11.5]),
        B("p", "The repository contains roughly 10,500 lines of backend Python (including tests), "
               "1,900 lines of dashboard TypeScript and 1,700 lines of Terraform. Rules, risk "
               "logic and context enrichment are shared libraries inside the backend rather than "
               "separate services, keeping the number of deployable services at four."),
        B("h2", "Security Rules"),
        B("p", "Each rule implements a common interface (`applies`, `evaluate`) and returns a "
               "rule match with evidence but no score; parameters such as role sets, forbidden "
               "ports and expected key holders are configuration data. Only *added* bindings are "
               "violations; removals are used to resolve findings. {tbl:rules} lists the rules and "
               "their framework mappings [@cisgcp], [@nist53], [@csf2]. Mapping a rule to a "
               "control is not a claim of compliance."),
        B("table", "rules", "Security rules, static severity and framework mappings",
          ["ID", "Detects", "Static severity", "CIS GCP 3.0", "NIST 800-53", "NIST CSF 2.0"],
          [["IAM-001", "Owner granted", "HIGH", "–", "AC-6", "PR.AA-05"],
           ["IAM-002", "Editor granted", "HIGH", "–", "AC-6", "PR.AA-05"],
           ["IAM-003", "Service-wide admin role to a user/group on project/folder/org", "MEDIUM",
            "–", "–", "PR.AA-05"],
           ["IAM-004", "Privileged role to an external principal", "HIGH", "1.1", "AC-3",
            "PR.AA-01, PR.AA-05"],
           ["IAM-005", "Privileged role to a service account on project/folder/org", "HIGH", "1.5",
            "AC-6", "PR.AA-05"],
           ["SA-001", "User-managed key older than 90 days", "MEDIUM", "1.7", "–", "PR.AA-01"],
           ["SA-002", "Key created for an unexpected service account", "MEDIUM", "1.4", "–",
            "PR.AA-01"],
           ["STORAGE-001", "Bucket open to allUsers / allAuthenticatedUsers (unless public access "
                           "prevention enforced)", "HIGH", "5.1", "AC-3", "PR.DS-01"],
           ["STORAGE-002", "High-sensitivity bucket open to a public or external principal",
            "CRITICAL", "5.1", "AC-3", "PR.DS-01, PR.AA-05"],
           ["NET-001", "Firewall ingress from 0.0.0.0/0 or ::/0 to a forbidden port or all ports",
            "HIGH", "3.6, 3.7", "SC-7", "PR.IR-01"]],
          widths=[1.9, 5.4, 1.8, 1.7, 1.7, 2.5]),
        B("h2", "Finding Lifecycle"),
        B("p", "Findings have seven states: OPEN, ACKNOWLEDGED, SUPPRESSED, REMEDIATION_PENDING, "
               "REMEDIATED, RESOLVED and REOPENED. The analyzer resolves a finding automatically "
               "when the binding is removed, a firewall rule is fixed or deleted, or a full-policy "
               "snapshot no longer contains it, and reopens it when the same condition is observed "
               "again. Administrators can acknowledge, suppress or reopen findings through the API. "
               "Every transition is appended to BigQuery `findings_history`."),
        B("h2", "Alerting"),
        B("p", "Alerting is policy-driven: CRITICAL and HIGH findings alert immediately when "
               "created or reopened, MEDIUM findings go to a daily digest and LOW findings are "
               "shown on the dashboard only. Storm prevention combines per-event grouping, a "
               "six-hour cooldown per finding, per-(event, channel) idempotency and a cap of 20 "
               "alerts per hour per channel. Channels are Slack (webhook), email (SMTP with "
               "STARTTLS) and a log channel; channel secrets are stored in Secret Manager and "
               "readable only by the analyzer. Each alert carries the top three score "
               "contributors."),
        B("h2", "Remediation Service"),
        B("p", "The analyzer's remediation proposer evaluates eight policy checks for each new or "
               "reopened finding: rule allowlisted, remediation supported, finding open, not "
               "synthetic, score at least 50, environment allowed, target parameters valid and "
               "resource allowlisted. If all pass it writes a record in state PROPOSED and "
               "publishes only the record identifier to the `remediation-requests` topic. The "
               "remediation service performs a dry run (reads the live bucket, checks the label, "
               "computes the intended state and rollback commands) and waits for approval. An "
               "administrator approves through the API, which re-checks the policy. On execution "
               "the service re-checks policy, approver role and live resource; if the switches "
               "`REMEDIATION_ENABLED` and `DRY_RUN` do not both permit execution, the record "
               "becomes BLOCKED and nothing changes. Otherwise it removes the public member with an "
               "etag precondition, re-reads the policy to verify, and records original, intended "
               "and resulting state. The loader rejects any configuration that disables approval."),
        B("h2", "API and Dashboard"),
        B("p", "The FastAPI service exposes about twenty endpoints with an OpenAPI description: "
               "findings (with evidence, explanation and timeline), identities, resources, risk "
               "summary and trends, events, rules, remediations (approve, reject), analytics "
               "(latency and detection accuracy) and settings. Users are authenticated by "
               "verifying Identity-Aware Proxy JWTs and are assigned an admin or viewer role; state "
               "changes require admin. A local developer mode exists for laptop use and refuses to "
               "start on Cloud Run. The Next.js dashboard has ten pages, including a finding detail "
               "page with \"Why this score?\", baseline versus context-aware scores, an event "
               "timeline and the remediation record."),
        B("h2", "Infrastructure as Code and Testing"),
        B("p", "All resources are defined in Terraform modules (APIs, IAM, Pub/Sub with dead "
               "letter, Firestore, BigQuery, Artifact Registry, Cloud Run, Eventarc, Scheduler). "
               "Container images are built by Cloud Build under a dedicated deployer identity. "
               "Safety switches are Terraform feature flags with safe defaults (remediation "
               "disabled, dry run on). The backend has 349 passing tests, including 51 security "
               "tests derived from the threat model (Chapter 8); 7 emulator-dependent "
               "tests are skipped in the unit run and executed separately as integration tests "
               "against the Pub/Sub and Firestore emulators. The frontend passes type checking, "
               "24 unit tests (including the cross-site request checks of the dashboard proxy) "
               "and a production build."),
    ]


def ch7():
    return [
        B("section", "main", None),
        B("chapter", "Experimental Setup"),
        B("h2", "Laboratory Environment"),
        B("p", "All experiments ran in a dedicated GCP project created for this work (region "
               "us-central1, no organisation node). The project is treated as production by team "
               "decision, so production context values apply to real findings unless a resource "
               "carries another environment label. The internal identity list contains the two "
               "team members' named accounts and the project's own service identities; the project "
               "owner's personal account is therefore classified as external, which is reported "
               "rather than hidden. Data Access audit logs are not enabled. All timestamps are UTC."),
        B("h2", "Scenarios"),
        B("table", "experiments", "Experiments and their execution in this report",
          ["Experiment", "Change in the laboratory", "Runs", "Status"],
          [["1 Owner privilege", "Owner on the project granted to a test service account without "
                                 "keys, then removed", "20", "Observed"],
           ["2 Editor privilege", "Same with Editor", "20", "Observed"],
           ["3 Public storage", "allUsers objectViewer on an empty test bucket, then removed",
            "20 (19 valid)", "Observed"],
           ["4 Service-account key", "User-managed key created on the test service account and "
                                     "deleted immediately (SA-002); the old-key case (SA-001) "
                                     "cannot be produced without backdating and stays synthetic",
            "5", "Observed / computed"],
           ["5 Context comparison", "Two empty buckets labelled development / production (both "
                                    "high sensitivity) made public; also computed on labelled "
                                    "inputs", "5 pairs", "Observed and computed"],
           ["6 Compound exposure", "Privilege + external identity + sensitive resource; granting "
                                   "Owner to a real external user requires an invitation, so "
                                   "this stays computed", "–", "Computed"],
           ["7 Remediation", "Remediation test bucket made public; proposal, dry run, approval, "
                             "execution, verification", "10 (+2 earlier)", "Observed"]],
          widths=[3.0, 8.2, 1.6, 2.2]),
        B("p", f"In addition, eleven labelled synthetic scenarios cover every rule plus a negative "
               f"control (a benign bucket-reader grant). They produce {N_FIND} expected rule "
               "matches and pass through the deployed pipeline with `source = SYNTHETIC`."),
        B("h2", "Measurement Procedure"),
        B("p", "Each run of Experiments 1–5 makes one real change, waits until the finding is "
               "OPEN or REOPENED, reverts the change and waits until the finding is RESOLVED. One "
               "test resource is reused per experiment, so repetitions reopen the same finding. The "
               "runner records the identifier of the triggering audit event; latencies are then "
               "computed exclusively from server-side timestamps joined by that identifier: "
               "audit-log `event_time`, ingestion `receive_time`, analyzer `processed_at` "
               "(BigQuery `events`), the finding transition's `recorded_at` (`findings_history`) "
               "and the alert's `sent_at` (`alert_history`). The laptop clock is used only for "
               "pacing. Statistics are min, median, mean, p95 (nearest rank) and max."),
        B("bullets", [
            "**Detection quality:** analyzer results compared with the scenario ground truth "
            "(`scripts/evaluate_detection.py`).",
            "**Risk-model behaviour:** `scripts/compare_scoring.py` (both models, sensitivity "
            "analysis) and `scripts/evaluate_refinements.py` (candidate refinements).",
            "**Remediation:** `scripts/experiment_remediation.py` approves through the API "
            "immediately after the dry run and records every timestamp of the remediation record.",
            "**Periodic baseline (H1):** the durations of 720 scheduled hourly scans over 30 days, "
            "taken from the Cloud Run request logs.",
            "**Throughput:** `scripts/benchmark_lab.py` publishes synthetic batches to the "
            "deployed pipeline and `scripts/benchmark_local.py` runs them in process; "
            "`scripts/analyze_phase10.py` combines BigQuery timestamps, Cloud Run request logs "
            "and Cloud Monitoring. On the laptop, Windows power throttling was disabled for the "
            "benchmark process, because it otherwise moved the process to efficiency cores "
            "and cut throughput by about 2.4 times mid-run.",
        ]),
        B("p", "Each result set is stored under `experiments/results/` with a README stating "
               "whether the data are observed, computed or modelled; all figures are regenerated "
               "from those files by `report/make_figures.py`."),
        B("h2", "Safety Controls During Experiments"),
        B("p", "Every change to real IAM was approved by the project owner beforehand. Test "
               "principals were service accounts without keys and test buckets were empty; a "
               "cleanup step in every run reverted the change even on failure, and all test "
               "resources were deleted afterwards (verified). Remediation execution was switched "
               "on only for the Experiment 7 batch and switched off immediately afterwards, which "
               "was verified on all four deployed services."),
    ]


def ch8():
    det_rows = [[r["rule_id"], r["tp"], r["fp"], r["fn"], r["precision"], r["recall"], r["f1"]]
                for r in DET]
    exp5_rows = [[r["rule_id"], r["case_dev"], r["case_prod"], r["baseline_dev"],
                  r["context_dev"], r["context_prod"], f"+{r['difference']}"] for r in EXP5]
    exp6_rows = [[r["step"], r["baseline_score"], r["context_score"], r["context_severity"]]
                 for r in EXP6]
    sens_rows = [[r["weight"].replace("_", " "), f"× {r['factor']}", r["max_abs_score_change"],
                  r["mean_abs_score_change"], f"{float(r['kendall_tau_vs_default']):.3f}"]
                 for r in SENS]
    lat_rows = []
    for exp, name in EXP_NAMES.items():
        d = l12(exp, "detected")
        res = l12(exp, "resolved")
        lat_rows.append([name, d["n"], d["min"], d["median"], d["mean"], d["p95"], d["max"],
                         res["median"] or "–"])
    lat_rows.append(["**All detections**", DET12["n"], DET12["min"], DET12["median"],
                     DET12["mean"], DET12["p95"], DET12["max"], ""])
    score_rows = [[EXP_NAMES[e], SC12[e]["rule_id"], f"{float(SC12[e]['risk_score']):.1f} "
                   f"{SC12[e]['severity']}", f"{float(SC12[e]['baseline_score']):.0f} "
                   f"{band(float(SC12[e]['baseline_score']))}"] for e in EXP_NAMES]
    ref_rows = [[n, f"{v['storage002_score']:.1f} {v['storage002_band']}", v["others_changed"],
                 f"{v['others_mean_abs_delta']:.2f}", f"{v['kendall_tau_all_vs_ctx']:.2f}",
                 "yes" if v["exp6_monotonic"] else "no"] for n, v in REF.items()]
    rem_steps = [("detection (event -> proposal)", "Detection: event → finding and proposal"),
                 ("dry run (proposal -> dry run)", "Dry run"),
                 ("human_approval_s", "Approval (scripted, immediate)"),
                 ("remediation (approval -> executed)", "Execution"),
                 ("verification (executed -> verified)", "Verification (re-read)"),
                 ("event -> verified secure state", "**Event → verified secure state**")]
    rem_rows = [[label, REM12[k]["min"], REM12[k]["median"], REM12[k]["mean"], REM12[k]["max"]]
                for k, label in rem_steps]
    rel_logs = REL12.get("log_counts", {})
    return [
        B("section", "main", None),
        B("chapter", "Results and Analysis"),
        B("p", "Results are labelled **observed** (measured in the laboratory project), "
               "**computed** (model output on labelled inputs) or **modelled** (derived from "
               "observed inputs with a stated model). Sample sizes are given with every result."),
        B("h2", "Detection Latency (RQ1)"),
        B("h3", "Repeated experiments"),
        B("p", f"Across Experiments 1–5, {DET12['n']} real misconfigurations were detected "
               f"(observed). The time from the audit-log event to the recorded finding was min "
               f"{DET12['min']:.2f} s, median {DET12['median']:.2f} s, mean {DET12['mean']:.2f} s, "
               f"p95 {DET12['p95']:.2f} s and max {DET12['max']:.2f} s ({{tbl:lat12}}, "
               "{fig:lat12}). Reverting each change resolved the finding with a similar latency. "
               "Almost all of the time is audit-log delivery: from receipt by the ingestion "
               "service to the recorded finding typically took well under one second on a warm "
               "instance."),
        B("table", "lat12", "Event → finding latency in seconds per experiment (observed)",
          ["Experiment", "n", "Min", "Median", "Mean", "p95", "Max", "Resolve median"], lat_rows,
          widths=[4.6, 0.9, 1.3, 1.5, 1.3, 1.3, 1.3, 2.8]),
        B("figure", "lat12", "Detection and resolution latency of real changes (observed)",
          FIG / "fig_p12_detection_latency.png"),
        B("h3", "Earlier single runs"),
        B("p", f"Single runs during development (Phases 2–9) are consistent with this "
               f"distribution but include its tail: audit log → ingestion for nine events had "
               f"median {ING_STATS['med']:.2f} s (max {ING_STATS['max']:.2f} s with a cold start, "
               "{fig:ing}), and one public-bucket change in Phase 8 was delivered by Eventarc only "
               "after about 36–38 s, and twice, giving an end-to-end time of 42.3 s. Audit-log "
               "delivery is Google-managed and varies over time; the repeated experiments did not "
               "reproduce such a delay, but it shows that the upper tail can exceed the observed "
               "p95."),
        B("figure", "ing", "Audit log → ingestion latency per event in Phase 2 (observed, n = 9)",
          FIG / "fig_ingestion_latency.png"),
        B("h3", "Comparison with periodic inspection (H1)"),
        B("p", f"The platform's hourly inventory scan provides the periodic baseline. The 720 "
               f"scheduled scans of the last 30 days took a median of "
               f"{H1['scan_duration_s']['median']:.1f} s (p95 {H1['scan_duration_s']['p95']:.1f} s, "
               "observed). A change made at a uniformly random time waits for the next scan, so "
               f"periodic detection takes on average {H1['periodic_expected_s']:.0f} s "
               f"(≈ {H1['periodic_expected_s'] / 60:.0f} min) and at the 95th percentile "
               f"{H1['periodic_p95_s']:.0f} s (≈ {H1['periodic_p95_s'] / 60:.0f} min) (modelled). The "
               f"event-driven path measured a median of {H1['event_driven_detect_median_s']:.1f} s "
               f"and p95 of {H1['event_driven_detect_p95_s']:.1f} s ({{fig:h1}}), i.e. more than two "
               "orders of magnitude faster. **H1 is supported** for the tested change types."),
        B("figure", "h1", "Event-driven versus hourly periodic detection (observed / modelled)",
          FIG / "fig_p12_h1_comparison.png"),
        B("h3", "Coverage gap: provider-created defaults"),
        B("p", "When the Compute Engine API was enabled, Google created the firewall rules "
               "`default-allow-ssh` and `default-allow-rdp` (ingress from 0.0.0.0/0) and granted "
               "the default compute service account the Editor role. **No audit-log entry of any "
               "type appeared** for these creations within 30 minutes (observed once). An "
               "audit-log-only design therefore has a structural false-negative class. The "
               "inventory scan detected all three (NET-001 twice, IAM-002), and a repeated scan of "
               "unchanged state was acknowledged entirely as duplicates (13 of 13). The two "
               "detection paths are complementary: events for speed, snapshots for coverage."),
        B("h2", "Detection Quality"),
        B("p", f"The eleven labelled scenarios were published to the deployed pipeline and "
               f"evaluated against ground truth: {DET_TP} true positives, {DET_FP} false positives "
               f"and {DET_FN} false negatives, i.e. precision, recall and F1 of 1.0 for every rule "
               "({tbl:det}); the negative control triggered no rule. In the repeated experiments "
               "every one of the 74 real changes produced the expected finding and nothing else "
               "was reported for the test resources. Because the scenarios were written together "
               "with the rules, this shows that the deployed system behaves as specified; it is "
               "not independent evidence of real-world accuracy."),
        B("table", "det", "Detection results on labelled synthetic scenarios",
          ["Rule", "TP", "FP", "FN", "Precision", "Recall", "F1"], det_rows,
          widths=[3.0, 1.6, 1.6, 1.6, 2.4, 2.4, 2.4]),
        B("p", f"The same evaluation was repeated on the real laboratory events of Experiments "
               f"1–5 by reading the rules each recorded event matched from BigQuery and comparing "
               f"them with the rules the change should trigger by definition "
               f"(`scripts/analyze_detection_quality.py`). Of {DETLAB_S['events']} events "
               f"({DETLAB_S['change_events']} changes and {DETLAB_S['revert_events']} reverts), "
               f"all {DETLAB_S['events_fully_correct']} were classified correctly: "
               f"{DETLAB_S['tp']} true positives, {DETLAB_S['fp']} false positives and "
               f"{DETLAB_S['fn']} false negatives, and every revert matched no rule ({{tbl:detlab}}, "
               "{fig:detq}). The public buckets of Experiment 5 carried a high-sensitivity label "
               "and therefore correctly matched STORAGE-002 as well as STORAGE-001. The ground "
               "truth follows from the rule definitions, which the authors also wrote, and five "
               "of the ten rules were exercised with real events; the result shows correct "
               "behaviour on real telemetry, not accuracy on unseen kinds of change. Because both "
               "scoring models score the same findings, their detection false positives are "
               "identical by construction; they differ only in prioritisation (RQ2)."),
        B("table", "detlab", "Detection results on real laboratory events (Experiments 1–5)",
          ["Rule", "TP", "FP", "FN", "Precision", "Recall", "F1"],
          [[r["rule_id"], r["tp"], r["fp"], r["fn"], r["precision"], r["recall"], r["f1"]]
           for r in DETLAB],
          widths=[3.0, 1.6, 1.6, 1.6, 2.4, 2.4, 2.4]),
        B("figure", "detq", "True positives, false positives and false negatives per rule "
                            "(synthetic: computed; laboratory: observed)",
          FIG / "fig_detection_quality.png"),
        B("p", "Real findings created by the scheduled scan were: the project owner's account "
               "holding Owner while not on the internal list (IAM-001 and IAM-004, context-aware "
               "83.5 CRITICAL vs baseline 65 HIGH), the two default firewall rules (NET-001, 79.5 "
               "CRITICAL vs 65 HIGH) and the default compute service account's Editor role "
               "(IAM-002, 63.5 HIGH vs 65 HIGH)."),
        B("h2", "Event Processing Reliability"),
        B("table", "rel", "Reliability (observed)",
          ["Check", "Result"],
          [["Phase 12 window (≈ 11.5 h): events published / processed",
            f"{rel_logs.get('event published', '–')} / {rel_logs.get('event processed', '–')}"],
           ["Phase 12: processing failures, rejected, redeliveries",
            f"{rel_logs.get('event processing failed', 0)}, {rel_logs.get('event rejected', 0)}, "
            f"{rel_logs.get('event in progress elsewhere; asking for redelivery', 0)}"],
           ["Phase 12: experiment events in BigQuery (exactly once)",
            f"{REL12['events_found_in_bigquery']} of {REL12['experiment_events']}"],
           ["Phase 3: duplicate published twice with the same event ID",
            "Second copy 409 (in progress), then acknowledged as duplicate; processed once"],
           ["Phase 3: malformed message", "Rejected (400) on 5 deliveries, then dead-lettered"],
           ["Phase 8: real duplicate delivery by Eventarc", "One finding transition, one alert"]],
          widths=[8.0, 7.0]),
        B("h2", "Throughput Under Load"),
        B("p", "Synthetic batches of 100, 500, 1,000, 5,000 and 10,000 events, with 5% of the "
               "events delivered twice, were published to the events topic in a single burst "
               "and processed by the deployed analyzer (Cloud Run, at most three instances, "
               "concurrency 80, 1 vCPU and 512 MiB each). Each event had its own principal or "
               "resource, so every event created its own findings. The same batches were also "
               "run in process on the authors' laptop with in-memory stores, three times each, "
               "to separate the cost of the analyzer code from that of the cloud services. The "
               "audit-log and ingestion leg is not part of this test; it was measured in Phase "
               "12. Latency is from publication (laptop clock, within about 0.6 s of Google "
               "time) to the analyzer's processing timestamp. Response codes come from the Cloud "
               "Run request logs, resource use from Cloud Monitoring (observed) "
               "({tbl:bench}, {fig:bench})."),
        B("table", "bench", "Throughput benchmark of the deployed analyzer (observed)",
          ["Events", "Processed", "Drain (s)", "Events/s", "p50 (s)", "p95 (s)", "HTTP 429",
           "HTTP 500", "Dead-lettered", "Local events/s"],
          [[_i(r["size"]),
            _i(r["processed_in_run"]) + (f" (+{r['recovered_by_replay']})"
                                         if int(r["recovered_by_replay"]) else ""),
            f"{float(r['drain_s']):.0f}", f"{float(r['throughput_ev_s']):.0f}",
            f"{float(r['latency_s_p50']):.1f}", f"{float(r['latency_s_p95']):.1f}",
            _i(r["http_429"]), _i(r["http_5xx"]), _i(r["dead_lettered"]),
            f"{float(lo['throughput_ev_s_median']):.0f}"]
           for r, lo in zip(LAB10U, LOC10, strict=True)],
          widths=[1.4, 1.9, 1.4, 1.4, 1.2, 1.2, 1.5, 1.5, 1.9, 1.6]),
        B("figure", "bench", "Throughput and latency by batch size (observed)",
          FIG / "fig_p10_throughput_latency.png"),
        B("p", "Up to 1,000 events, every event was processed exactly once within "
               f"{float(LAB10BY[1000]['drain_s']):.0f} s, without a single failed request; the "
               f"100-event batch was slower ({float(LAB10BY[100]['latency_s_p50']):.0f} s "
               "median) because the analyzer started from zero instances and Pub/Sub raises its "
               "push rate gradually. In the laboratory the analyzer sustained about "
               f"{min(float(LAB10BY[s]['throughput_ev_s']) for s in (500, 1000, 5000, 10000)):.0f}"
               f"–{max(float(LAB10BY[s]['throughput_ev_s']) for s in (500, 1000, 5000, 10000)):.0f}"
               " events per second, limited by the three-instance cap and by waiting on "
               "Firestore and BigQuery (about "
               f"{float(LAB10BY[1000]['firestore_writes_per_event']):.1f} Firestore writes per "
               "event) rather than by CPU (instance CPU utilisation p99 at most "
               f"{max(float(r['cpu_util_p99_max']) for r in LAB10U) * 100:.0f}%, memory at most "
               f"{max(float(r['mem_util_p99_max']) for r in LAB10U) * 100:.0f}%): the same code "
               "processed about "
               f"{float(LOC10[0]['throughput_ev_s_median']):.0f} events per second on one laptop "
               f"core ({float(LOC10[0]['latency_ms_p50_median']):.1f} ms median) and never "
               "failed (0 errors in 49,800 local messages)."),
        B("figure", "benchresp", "Analyzer push responses per published message (observed)",
          FIG / "fig_p10_responses.png"),
        B("p", "Beyond 1,000 events the three-instance limit was reached ({fig:benchresp}). "
               f"For 5,000 events Cloud Run aborted {_i(LAB10BY[5000]['http_5xx'])} requests "
               "(HTTP 500, 'no available instance') and rejected "
               f"{_i(LAB10BY[5000]['http_429'])} (HTTP 429); Pub/Sub retried them and all 5,000 "
               "events were still processed exactly once, with a median latency of "
               f"{float(LAB10BY[5000]['latency_s_p50']):.0f} s. For 10,000 events "
               f"{_i(LAB10BY[10000]['http_429'])} requests were rejected and "
               f"{_i(LAB10BY[10000]['dead_lettered'])} messages used up their five delivery "
               "attempts and were moved to the dead-letter topic, so "
               f"{REPLAY10['events_missing_before_replay']} events "
               f"({REPLAY10['events_missing_before_replay'] / 100:.2f}%) were not processed by "
               "the pipeline. All of them were found in the dead-letter subscription and "
               "processed after a manual replay (`scripts/replay_dead_letters.py`), so no event "
               "was lost silently; recovery, however, needed an operator. Duplicates were "
               "handled correctly in every batch (HTTP 409 while the first copy was in "
               "progress, then acknowledged), and BigQuery held exactly one row per event."),
        B("p", "A worst-case batch of 1,000 events that all updated the same 14 findings "
               f"produced {_i(LAB10R['http_5xx'])} transaction failures ('failed to commit "
               "transaction in 5 attempts', Firestore document contention); retries processed "
               f"every event, with median latency {float(LAB10R['latency_s_p50']):.0f} s. In "
               "normal operation one binding rarely changes many times per second, but the "
               "result shows the cost of per-finding transactions under a burst of identical "
               "changes. Two measurement effects were also observed: BigQuery made some "
               "streamed rows visible to queries more than 20 minutes after they were written, "
               "and Cloud Monitoring's request count under-reported requests; both were "
               "corrected by re-reading the data after the run and counting the request logs. "
               "These are laboratory results for one small project and one deployment size; "
               "they do not establish enterprise-scale performance."),
        B("h2", "Risk Scoring: Static Versus Context-Aware (RQ2)"),
        B("h3", "Differentiation"),
        B("p", f"Across the {N_FIND} findings produced by the {N_SCEN} labelled scenarios "
               f"(computed), the baseline produced {DISTINCT_BASE} distinct scores and the "
               f"context-aware model {DISTINCT_CTX} ({{fig:bvc}}). Relative to the baseline, "
               f"{BAND_UP} findings moved to a higher severity band, {BAND_DOWN} to a lower band "
               f"and {BAND_SAME} stayed in the same band. The rank correlation between the two "
               f"models was Kendall's τ-b = {TAU_BASE_CTX:.2f}: the context-aware model reorders "
               "the findings substantially rather than rescaling them."),
        B("figure", "bvc", "Baseline versus context-aware score for each synthetic finding "
                           "(computed)", FIG / "fig_baseline_vs_context.png"),
        B("p", "{fig:comp} shows how the six components contribute to each scenario's score. "
               "Privilege dominates owner and editor grants, while exposure and identity dominate "
               "public bucket findings."),
        B("figure", "comp", "Component contributions per scenario (computed)",
          FIG / "fig_component_contributions.png"),
        B("h3", "Scores of the real experiment findings"),
        B("p", "{tbl:sc12} lists the scores the deployed platform assigned in the repeated "
               "experiments (observed; identical in every repetition because the model is "
               "deterministic). The baseline gives all four IAM and storage cases the same 65, "
               "whereas the context-aware model ranks Owner above Editor above a public bucket, "
               "and rates an unexpected service-account key HIGH instead of MEDIUM because it "
               "concerns an identity that can act on the whole project."),
        B("table", "sc12", "Scores assigned to real experiment findings (observed)",
          ["Experiment", "Rule", "Context-aware", "Baseline"], score_rows,
          widths=[6.0, 2.6, 3.2, 3.2]),
        B("h3", "Experiment 5: same violation, different context"),
        B("p", f"On real buckets that differ only in their environment label, the context-aware "
               f"score was {float(SC12['exp5-development']['risk_score']):.1f} in development and "
               f"{float(SC12['exp5-production']['risk_score']):.1f} in production, a difference of "
               f"{EXP5_REAL_DIFF:.0f} points, while the baseline was 65 for both (observed, 5 "
               "pairs). On the labelled inputs, the difference was "
               f"{min(EXP5_DIFF):.0f}–{max(EXP5_DIFF):.0f} points ({{tbl:exp5}}, {{fig:exp5}}, "
               "computed). This is the central behaviour the model was designed to show."),
        B("table", "exp5", "Experiment 5 on labelled inputs: development versus production (computed)",
          ["Rule", "Development case", "Production case", "Baseline", "Ctx dev", "Ctx prod", "Δ"],
          exp5_rows, widths=[1.9, 3.5, 3.9, 1.5, 1.4, 1.5, 1.3]),
        B("figure", "exp5", "Experiment 5 scores on labelled inputs (computed)",
          FIG / "fig_experiment5_context_pairs.png"),
        B("h3", "Experiment 6: compound exposure"),
        B("table", "exp6", "Experiment 6: adding risk factors one at a time (computed)",
          ["Step", "Baseline", "Context-aware", "Band"], exp6_rows, widths=[8.0, 2.0, 2.6, 2.4]),
        B("p", "The context-aware score rises monotonically as production context, an external "
               "identity and finally Owner granted by an external actor are added, crossing from "
               "MEDIUM to CRITICAL, while the baseline stays at 65 throughout ({fig:exp6})."),
        B("figure", "exp6", "Experiment 6 compound ladder (computed)", FIG / "fig_experiment6_compound.png"),
        B("h3", "Weight sensitivity"),
        B("p", f"Changing one weight by ×0.5 or ×1.5 (renormalised) changed individual scores by at "
               f"most {SENS_MAX:.1f} points (privilege weight), and the ranking agreement with the "
               f"default model stayed at Kendall's τ ≥ {SENS_TAU_MIN:.2f} in all "
               f"{len(SENS)} variants ({{tbl:sens}}, {{fig:sens}}). Changing the asset-sensitivity "
               "weight did not change the ranking at all, because most scenario assets are "
               "production; this corpus therefore cannot show that weight's effect well."),
        B("table", "sens", "One-at-a-time weight sensitivity (computed)",
          ["Weight", "Factor", "Max |Δ|", "Mean |Δ|", "Kendall's τ"], sens_rows,
          widths=[4.6, 2.0, 2.4, 2.4, 2.6]),
        B("figure", "sens", "Score change and ranking stability under weight changes (computed)",
          FIG / "fig_sensitivity.png"),
        B("h3", "Observed weakness and candidate refinements"),
        B("p", "A public bucket of sensitive customer data (STORAGE-002) scores 69.5 (HIGH) with "
               "ctx-1.0 but 90 (CRITICAL) with the baseline, lower than an Editor grant to an "
               "external user (81). The 30 % privilege weight combined with a low privilege value "
               "for read-only access under-rates data exposure, where reading *is* the harm. Three "
               "refinements were evaluated against criteria fixed beforehand: the target must reach "
               "CRITICAL, collateral change on all other findings should be small, and the "
               "Experiment 5 and 6 behaviour must be kept ({tbl:ref}, {fig:ref}, computed)."),
        B("table", "ref", "Candidate refinements of ctx-1.0 (computed)",
          ["Variant", "STORAGE-002", "Others changed", "Mean |Δ| others", "τ vs ctx-1.0",
           "Exp. 6 monotonic"], ref_rows, widths=[3.6, 2.6, 2.0, 2.4, 2.2, 2.2]),
        B("figure", "ref", "Effect of the candidate refinements (computed)",
          FIG / "fig_p12_refinements.png"),
        B("p", "All three variants fix the target. The CRITICAL floor (R-c) changes nothing else "
               "but re-introduces context-blindness: the same sensitive bucket in development "
               "would also score 90. The per-category weights (R-b) alter two findings. The "
               "data-exposure override (R-a) changes only the STORAGE-001 finding on the same "
               "sensitive bucket, which keeps the two findings for one grant consistent, and it "
               "has a plain explanation (\"read access to sensitive data counts as high "
               "privilege\"). R-a is therefore the recommended basis for a ctx-1.1; ctx-1.0 "
               "remains deployed until the team decides."),
        B("h2", "Alerting"),
        B("p", f"The {ALERT12['total']} alert decisions for the experiment events comprised "
               f"{ALERT12['by_status'].get('SENT', 0)} e-mails sent (one per finding) and "
               f"{ALERT12['by_status'].get('SUPPRESSED', 0)} suppressions by the six-hour "
               "cooldown, as designed: twenty repetitions of the same misconfiguration produced "
               "one e-mail, not twenty. The latency from the audit-log event to the sent e-mail "
               f"was median {ALERT12['sent_latency_s']['median']:.2f} s, mean "
               f"{ALERT12['sent_latency_s']['mean']:.2f} s and max "
               f"{ALERT12['sent_latency_s']['max']:.2f} s (observed, n = "
               f"{ALERT12['sent_latency_s']['n']}, SMTP hand-off). Earlier, a single run in "
               "Phase 8 also showed exactly one alert despite duplicate delivery by Eventarc "
               "({fig:alertlat})."),
        B("figure", "alertlat", "Alert latency from the audit-log event to the sent e-mail "
                                "(observed)", FIG / "fig_alert_latency.png"),
        B("h2", "Controlled Remediation (RQ3, Experiment 7)"),
        B("p", f"All {S12['remediation']['runs']} execute runs ended VERIFIED; each removed only "
               "`allUsers` from the one role, re-read the policy to confirm, and the platform's own "
               "audit event of the fix resolved the finding. The time from the misconfiguration to "
               f"a verified secure state was median "
               f"{float(REM12['event -> verified secure state']['median']):.2f} s and max "
               f"{float(REM12['event -> verified secure state']['max']):.2f} s ({{tbl:rem12}}, "
               "{fig:rem12}). Detection dominates; execution and verification together took about "
               "two seconds. A dry-run batch earlier (Phase 9) confirmed that with execution "
               "switched off an approved remediation is recorded as BLOCKED and nothing changes."),
        B("table", "rem12", "Experiment 7: latency by step in seconds (observed, n = 10)",
          ["Step", "Min", "Median", "Mean", "Max"], rem_rows, widths=[7.4, 1.9, 1.9, 1.9, 1.9]),
        B("figure", "rem12", "Experiment 7 step latencies (observed, n = 10)",
          FIG / "fig_p12_remediation_steps.png"),
        B("p", "The approval in these runs was scripted and immediate, so the totals represent "
               "the machine path plus a near-zero human delay; a real approver adds their reaction "
               "time. No manual-remediation baseline was measured. Compared with the periodic "
               f"baseline, a manual fix after hourly inspection cannot be faster than the "
               f"inspection delay itself (expected {H1['periodic_expected_s'] / 60:.0f} min), which "
               "is a lower bound for that baseline. **H3 is supported against periodic inspection "
               "with manual repair**; against event-driven alerting followed by a human fix, the "
               "difference is the human response time, which this study did not measure."),
        B("h2", "Operational Cost (RQ4)"),
        B("p", "The architecture was designed for low idle cost: all compute scales to zero, "
               "there are no virtual machines, load balancers or NAT gateways, BigQuery tables are "
               "partitioned with expiry, and Data Access logs are off. The Cloud Billing report "
               f"for the laboratory project ({COST['period']['start']} to "
               f"{COST['period']['end']}, {COST_DAYS} days, all phases including the Phase 12 "
               f"experiments) shows a usage cost of USD {BILL['usage_cost_usd']:.2f} before "
               f"credits, credits of USD {-BILL['other_savings_usd']:.2f}, and a net charge of "
               f"USD {BILL['net_unrounded_usd']:.6f}, which rounds to USD 0.00 "
               "({tbl:cost})."),
        B("table", "cost", "Operating cost of the laboratory deployment",
          ["Quantity", "Value", "Type"],
          [["Usage cost before credits", f"USD {BILL['usage_cost_usd']:.2f}", "Observed (billing export)"],
           ["Credits", f"USD {BILL['other_savings_usd']:.2f}", "Observed (billing export)"],
           ["Net charge", f"USD {BILL['net_unrounded_usd']:.6f}", "Observed (billing export)"],
           ["Distinct events processed", f"{VOL['events']}", "Observed (BigQuery)"],
           ["Findings recorded", f"{VOL['findings']} ({VOL['real_findings']} real)", "Observed (BigQuery)"],
           ["Cost per month (before credits)", f"USD {CD['gross_per_month_usd']:.2f}", "Derived"],
           ["Cost per 1,000 events (before credits)", f"USD {CD['gross_per_1000_events_usd']:.2f}", "Derived"],
           ["Cost per finding (before credits)", f"USD {CD['gross_per_finding_usd']:.3f}", "Derived"]]),
        B("p", "The derived figures are averages over the whole period, not marginal costs. Most "
               "of the cost is fixed (the hourly inventory scan, scheduler jobs and stored data) and "
               "does not grow with the event count, so the cost per 1,000 events is an upper bound "
               "for this volume and would fall as volume rises. The export is grouped by project, "
               "so the cost cannot be attributed to individual services, and billing data for the "
               "last day may be incomplete. The figures apply to one small project with low event "
               "volume; an organisation-wide deployment with many projects and frequent changes "
               "was not measured. **For the laboratory workload, RQ4 is answered: the platform ran "
               "for under one US dollar in total before credits.**"),
        B("h2", "Security of the Platform"),
        B("p", "A monitor that can be fooled, silenced or misused is worse than none, so the "
               "platform itself was threat-modelled along the chain threat actor → fake event → "
               "ingestion → analyzer → risk engine → remediation. Eleven threats were analysed "
               "with STRIDE: event spoofing, unauthorised dashboard access, credential "
               "compromise, malicious event content, unauthorised remediation, excessive "
               "application privileges, data leakage, alert manipulation, replay and duplicate "
               "events, denial of service, and supply-chain compromise. Each threat is mapped to "
               "controls and to tests (`docs/threat-model.md`). The central design property held "
               "under test: a remediation request carries only a record identifier, so neither "
               "an event nor a crafted message can choose the action or the resource, and a "
               "spoofed 'bucket made public' event for a private bucket ends as NOT_NEEDED "
               "because the dry run reads the live policy."),
        B("table", "secrev", "Security review of the platform (Phase 11)",
          ["Check", "Result"],
          [["Dashboard proxy", "Found and fixed: forwarded any POST as JSON, which allowed "
                               "cross-site request forgery of status changes and approvals; "
                               "now only same-origin JSON requests"],
           ["Slack alerts", "Found and fixed: event fields could inject links or channel-wide "
                            "mentions; now escaped"],
           ["API", "Per-user rate limits; Content Security Policy, HSTS and frame protection "
                   "added"],
           ["Dependencies", "pip-audit: none; npm audit: 5 advisories (3 critical) → 0 after "
                            "upgrades"],
           ["Secrets", "No credentials in the full git history; secrets only in Secret Manager"],
           ["Identities", "Live IAM policy matches Terraform; broad roles remain only on "
                          "non-platform accounts (reported)"],
           ["Tests", "51 security tests (unauthorised access, privilege escalation, invalid and "
                     "hostile payloads, replay, unauthorised remediation)"]],
          widths=[3.4, 11.6]),
        B("p", "The capacity weakness found in the throughput benchmark was also addressed: the "
               "analyzer may now scale to ten instances, Pub/Sub retries back off up to 600 s, a "
               "scheduled job replays valid dead-lettered events (at most three times each, "
               "never malformed messages or remediation requests), and Cloud Monitoring raises an "
               "e-mail alert on any dead-lettered message. An end-to-end test confirmed the "
               "behaviour: a malformed message was dead-lettered after five attempts within two "
               "minutes, the replay job kept it instead of replaying it, and the dead-letter "
               "metric was recorded. The 10,000-event burst was not repeated after the change."),
        B("h2", "Summary of Findings"),
        B("table", "summary", "Status of the hypotheses",
          ["Hypothesis", "Evidence", "Status"],
          [["H1 faster than periodic inspection",
            f"Median {DET12['median']:.1f} s / p95 {DET12['p95']:.1f} s (n = {DET12['n']}) vs "
            f"expected {H1['periodic_expected_s'] / 60:.0f} min for an hourly scan",
            "Supported (observed / modelled)"],
           ["H2 more differentiated prioritisation",
            f"{DISTINCT_CTX} vs {DISTINCT_BASE} distinct scores; real dev/prod pair separated by "
            f"{EXP5_REAL_DIFF:.0f} points; robust to weight changes (τ ≥ {SENS_TAU_MIN:.2f})",
            "Supported (observed and computed)"],
           ["H3 remediation reduces response latency",
            f"Verified secure state in median "
            f"{float(REM12['event -> verified secure state']['median']):.1f} s (n = 10)",
            "Supported vs periodic + manual; human-response baseline not measured"],
           ["RQ4 operating cost (no hypothesis)",
            f"USD {BILL['usage_cost_usd']:.2f} before credits over {COST_DAYS} days "
            f"(≈ USD {CD['gross_per_month_usd']:.2f} per month); net charge ≈ USD 0",
            "Answered for the laboratory workload (observed)"]],
          widths=[4.0, 7.2, 3.8]),
    ]


def _dry_detect():
    t = {k: datetime.fromisoformat(v) for k, v in REM_DRY["timestamps"].items() if v}
    return (t["proposed (detected)"] - t["event_time"]).total_seconds()


def ch9():
    return [
        B("section", "main", None),
        B("chapter", "Limitations"),
        B("bullets", [
            "**GCP-specific and narrow rule coverage.** Ten rules for one cloud provider; findings "
            "do not generalise to other clouds or to the many misconfigurations SCC and CSPM "
            "products cover.",
            "**Laboratory environment and sample size.** One small project without an "
            "organisation node; 20 repetitions per main experiment and 10 for remediation. Test "
            "principals were internal service accounts and test buckets were empty. No claim of "
            "production-scale performance is made.",
            "**Capacity under bursts.** With at most three analyzer instances, a burst of "
            "10,000 events exhausted the delivery attempts of "
            f"{REPLAY10['events_missing_before_replay']} events, which then needed a manual "
            "dead-letter replay. The capacity was then raised and an automatic replay and "
            "an alert were added, but the burst was not repeated afterwards. The benchmark "
            "bypassed audit-log delivery and ingestion and used synthetic events.",
            "**Weight subjectivity.** The ctx-1.0 weights and scales are expert judgement. The "
            "sensitivity analysis shows robustness of the ranking, not correctness, and no "
            "ground-truth risk labels or independent expert rankings exist.",
            "**Synthetic evaluation of parts of the model.** Experiment 6, the refinement "
            "evaluation and the detection-quality result use scenarios written by the authors "
            "together with the rules.",
            "**Dependency on GCP telemetry.** Audit-log delivery latency is Google-managed; it was "
            "a few seconds in the repeated experiments but more than half a minute in an earlier "
            "single run. Provider-created defaults emit no audit log and are visible only to the "
            "periodic scan.",
            "**Classification drives context.** Wrong labels or name patterns produce wrong asset "
            "sensitivity and therefore wrong scores; the explanation shows the source used.",
            "**Remediation scope and approval.** One action (removing a public member from "
            "allowlisted test buckets); rollback is recorded as commands but not automated. The "
            "approval in Experiment 7 was scripted, and no human-response baseline was measured.",
            "**Known functional gap.** Deleting a service-account key does not yet resolve its "
            "SA-002/SA-001 finding automatically.",
            "**Cloud dashboard sign-in.** The dashboard and API were deployed behind "
            "Identity-Aware Proxy, but end-to-end sign-in through IAP was not verified; the "
            "evaluation used the dashboard run locally against live data.",
            "**Comparison with Security Command Center.** No functional comparison was made, and "
            "no superiority is implied.",
        ]),
    ]


def ch10():
    return [
        B("section", "main", None),
        B("chapter", "Conclusion and Future Work"),
        B("h2", "Conclusion"),
        B("p", "This project built and evaluated a lightweight, GCP-native platform that detects "
               "ten high-impact IAM and configuration misconfigurations, scores them with a "
               "context-aware and explainable model, alerts, and remediates a selected case under "
               f"strict control. In the laboratory, {DET12['n']} real misconfigurations were "
               f"detected a median of {DET12['median']:.1f} s (p95 {DET12['p95']:.1f} s) after the "
               f"audit-log event, compared with an expected {H1['periodic_expected_s'] / 60:.0f} "
               "minutes for hourly inspection (RQ1, H1). Every event was processed exactly once and "
               "repeated misconfigurations produced one alert each instead of a storm. Ten "
               "controlled remediations reached a verified secure state in a median of "
               f"{float(REM12['event -> verified secure state']['median']):.1f} s, with approval, "
               "allowlisting and an IAM condition limiting what could change (RQ3)."),
        B("p", f"For the central research question, RQ2, the context-aware model differentiated "
               f"findings far more than the static baseline ({DISTINCT_CTX} vs {DISTINCT_BASE} "
               f"distinct scores), raised the same violation by {EXP5_REAL_DIFF:.0f} points on a "
               "real production bucket compared with a development one, ordered real Owner, Editor "
               "and public-bucket findings that the baseline scored identically, and kept its "
               "ranking under moderate weight changes. Its weakness for read-only exposure of "
               "sensitive data was confirmed and a targeted refinement (R-a) was identified. The "
               "work also showed that audit-log-driven detection alone misses provider-created "
               "defaults, so event and inventory sources should be combined."),
        B("p", f"For RQ4, the whole laboratory deployment cost USD {BILL['usage_cost_usd']:.2f} "
               f"before credits over {COST_DAYS} days (about USD {CD['gross_per_month_usd']:.2f} "
               "per month), and credits covered all of it, so a serverless, scale-to-zero design "
               "makes continuous IAM monitoring of a small project almost free. Costs at "
               "organisation scale remain to be measured."),
        B("h2", "Future Work"),
        B("bullets", [
            "Adopt and evaluate refinement R-a as ctx-1.1, and obtain independent expert rankings "
            "of the scenarios to compare both models against.",
            "Measure a human-response baseline for remediation and alert-driven manual repair.",
            "Repeat the burst benchmark with the hardened capacity settings, and reduce "
            "Firestore writes per event (about 4.3).",
            "Close the remaining security items: a second approver for execution, a "
            "least-privilege custom role instead of the analyzer's security-reviewer role, "
            "nonce-based Content Security Policy and dependency audits in continuous "
            "integration.",
            "Extend coverage to organisation and folder scopes, more services and further "
            "remediation actions with automated rollback; resolve findings on key deletion.",
            "Add reliable behavioural context (first-time actor, unusual time) once a baseline of "
            "normal activity exists.",
            "Repeat the experiments in a larger, multi-project environment and over a longer "
            "period to observe the tail of audit-log delivery latency.",
        ]),
    ]


def back_matter():
    return [
        B("section", "main", None),
        B("unnumbered", "References"),
        B("references"),
        B("section", "main", None),
        B("appendix", "A", "Risk Model Configuration"),
        B("p", "Configuration file `backend/config/risk_model.yaml` (model version ctx-1.0), "
               "abridged:"),
        B("code", (ROOT / "backend/config/risk_model.yaml").read_text(encoding="utf-8")
          .split("# 1. Privilege")[0]),
        B("section", "main", None),
        B("appendix", "B", "Remediation Policy"),
        B("code", (ROOT / "backend/config/remediation.yaml").read_text(encoding="utf-8")),
        B("section", "main", None),
        B("appendix", "C", "Reproducing the Results"),
        B("table", "repro", "Scripts and result locations",
          ["Purpose", "Command / location"],
          [["Deploy infrastructure", "`terraform -chdir=terraform/environments/lab apply`; "
                                     "`scripts/deploy.ps1`"],
           ["Synthetic events", "`scripts/generate_test_events.py --scenario all --publish`"],
           ["Detection quality", "`scripts/evaluate_detection.py`"],
           ["Latency export", "`scripts/export_latency.py`"],
           ["Risk-model comparison", "`scripts/compare_scoring.py --out experiments/results/…`"],
           ["Experiment 7", "`scripts/experiment_remediation.py --expect dry-run|execute`"],
           ["Experiments 1–5", "`scripts/experiment_detection.py exp1 … exp5`; "
                               "`scripts/analyze_phase12.py`"],
           ["Detection quality on lab events", "`scripts/analyze_detection_quality.py`"],
           ["Throughput", "`scripts/benchmark_lab.py`, `scripts/benchmark_local.py`, "
                          "`scripts/analyze_phase10.py`"],
           ["Cost", "`scripts/analyze_cost.py`"],
           ["Security tests", "`pytest backend/tests/security`; threat model "
                              "`docs/threat-model.md`"],
           ["Demonstration", "`docs/demo.md`"],
           ["Figures and this report", "`report/make_figures.py`, `report/build_report.py`"],
           ["Raw results", "`experiments/results/<date>-<phase>/`"]],
          widths=[4.0, 11.0]),
        B("pagebreak"),
        B("pagebreak"),  # two blank pages at the end (item 16 of the arrangement)
    ]


def build():
    blocks = [
        B("section", "cover"),
        raw(cover),
        B("section", "prelim", 1),
        raw(title_page), B("pagebreak"),
        raw(approval), B("pagebreak"),
        raw(declaration), B("pagebreak"),
        raw(dedication), B("pagebreak"),
        raw(acknowledgement), B("pagebreak"),
        raw(abstract), B("pagebreak"),
        raw(toc_page), B("pagebreak"),
        raw(lot_page), B("pagebreak"),
        raw(lof_page), B("pagebreak"),
        raw(abbrev_page),
    ]
    for chapter in (ch1, ch2, ch3, ch4, ch5, ch6, ch7, ch8, ch9, ch10, back_matter):
        blocks += chapter()
    r = Report(REFS)
    r.render(blocks)
    OUT.mkdir(exist_ok=True)
    path = OUT / "MCS_Project_Report.docx"
    r.save(path)
    words = len(ABSTRACT.split("<<")[0].split())
    print(f"wrote {path}")
    print(f"abstract words (without placeholder): {words}  (limit 150)")
    print(f"references: {len(r.ref_order)} cited of {len(REFS)} defined")
    unused = set(REFS) - set(r.ref_order)
    if unused:
        print("unused references:", ", ".join(sorted(unused)))


if __name__ == "__main__":
    build()
