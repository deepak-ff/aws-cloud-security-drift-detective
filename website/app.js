// AWS Cloud Security Drift Detective — demo site logic (no backend, all simulated)

const SCENARIOS = [
  {
    id: 1, title: "Public S3 Bucket", sub: "Bucket created with public-read ACL",
    severity: "CRITICAL", mode: "Auto-remediate",
    desc: "A developer creates a bucket with --acl public-read. CloudTrail logs PutBucketAcl, EventBridge fires Lambda, and public access is blocked within ~60s.",
    trigger: "PutBucketAcl / CreateBucket",
    steps: ["CloudTrail logs the CreateBucket API call", "EventBridge rule matches the event", "Lambda checks bucket ACL — public access found", "Lambda applies Block Public Access (all 4 settings)", "SNS alert sent to security team", "Remediation logged to CloudWatch"],
    logs: [
      ["info",  "[EVENT] CreateBucket bucket=public-test-1734… acl=public-read"],
      ["info",  "[RULE] guardrail-s3-public matched → invoking Lambda"],
      ["warn",  "[DETECT] Public ACL detected on bucket public-test-1734…"],
      ["info",  "[ACTION] PutPublicAccessBlock BlockPublicAcls=true BlockPublicPolicy=true"],
      ["ok",    "[REMEDIATION] Public access blocked — status=SUCCESS"],
      ["ok",    "[SNS] Alert published to security-alerts topic"],
      ["ok",    "[LOG] Remediation recorded in /aws/lambda/guardrail-remediation"],
    ],
    verify: "aws s3api get-public-access-block --bucket <BUCKET_NAME>",
  },
  {
    id: 2, title: "Unencrypted S3 Bucket", sub: "Bucket created without default encryption",
    severity: "HIGH", mode: "Auto-remediate",
    desc: "A bucket is created with no encryption. The guardrail enforces AES-256 default encryption automatically.",
    trigger: "CreateBucket",
    steps: ["CloudTrail logs CreateBucket", "EventBridge triggers Lambda", "Lambda checks bucket encryption — missing", "Lambda enables AES-256 default encryption", "SNS alert sent", "Action logged to CloudWatch"],
    logs: [
      ["info",  "[EVENT] CreateBucket bucket=no-encryption-test-…"],
      ["warn",  "[DETECT] BucketEncryptionMissing on no-encryption-test-…"],
      ["info",  "[ACTION] PutBucketEncryption SSEAlgorithm=AES256"],
      ["ok",    '{"event":"BucketEncryptionMissing","action":"EnableDefaultEncryption","encryption_type":"AES256","status":"SUCCESS"}'],
      ["ok",    "[SNS] Compliance alert published"],
    ],
    verify: "aws s3api get-bucket-encryption --bucket <BUCKET_NAME>",
  },
  {
    id: 3, title: "Overly Permissive IAM Policy", sub: "s3:* on Resource * (wildcard)",
    severity: "HIGH", mode: "Alert only (manual review)",
    desc: "An IAM policy grants s3:* on *. Auto-fixing IAM could break workloads, so the guardrail alerts a human to apply least-privilege instead.",
    trigger: "CreatePolicy",
    steps: ["CloudTrail logs CreatePolicy", "Lambda evaluates the policy document", "Wildcard action + wildcard resource found", "No auto-fix — risk too high", "HIGH-risk alert sent to security team", "Manual remediation steps included in alert"],
    logs: [
      ["info",  "[EVENT] CreatePolicy policy=RiskyS3Policy"],
      ["crit",  "[DETECT] WildcardPermission: Action=s3:* Resource=*"],
      ["warn",  "[POLICY] Auto-remediation skipped — manual review required"],
      ["warn",  "⚠️ IAM Policy Violation Detected — Risk Level: HIGH"],
      ["info",  "[SNS] Alert sent with least-privilege recommendation"],
    ],
    verify: "aws logs filter-log-events --log-group-name /aws/lambda/guardrail-remediation --filter-pattern WildcardPermission",
  },
  {
    id: 4, title: "Security Group Open to Internet", sub: "SSH (port 22) allowed from 0.0.0.0/0",
    severity: "CRITICAL", mode: "Alert only (manual review)",
    desc: "A security group opens SSH to the entire internet. The guardrail pages the team to restrict it to a corporate IP range.",
    trigger: "AuthorizeSecurityGroupIngress",
    steps: ["CloudTrail logs AuthorizeSecurityGroupIngress", "Lambda inspects ingress rules", "Port 22 open to 0.0.0.0/0 detected", "No auto-fix — could lock out admins", "CRITICAL alert sent", "Recommendation: restrict to corporate CIDR"],
    logs: [
      ["info",  "[EVENT] AuthorizeSecurityGroupIngress sg=sg-0abc1234… port=22 cidr=0.0.0.0/0"],
      ["crit",  "[DETECT] Security group misconfiguration — SSH open to internet"],
      ["warn",  "[POLICY] Auto-remediation skipped — manual review required"],
      ["crit",  "🔴 Critical: sg-0abc1234… — Recommended: restrict to corporate IP range"],
      ["ok",    "[SNS] Critical alert published"],
    ],
    verify: "aws ec2 describe-security-groups --group-ids <SG_ID>",
  },
  {
    id: 5, title: "S3 Versioning Not Enabled", sub: "Bucket created without versioning",
    severity: "MEDIUM", mode: "Auto-remediate",
    desc: "Versioning protects against accidental deletes and ransomware overwrites. The guardrail enables it automatically.",
    trigger: "CreateBucket",
    steps: ["CloudTrail logs CreateBucket", "Lambda checks bucket versioning — disabled", "Lambda enables versioning", "SNS alert sent", "Action logged to CloudWatch"],
    logs: [
      ["info",  "[EVENT] CreateBucket bucket=no-versioning-…"],
      ["warn",  "[DETECT] Versioning not enabled on no-versioning-…"],
      ["info",  "[ACTION] PutBucketVersioning Status=Enabled"],
      ["ok",    "[REMEDIATION] Versioning enabled — status=SUCCESS"],
      ["ok",    "[SNS] Alert published"],
    ],
    verify: "aws s3api get-bucket-versioning --bucket <BUCKET_NAME>",
  },
  {
    id: 6, title: "CloudTrail Logging Disabled", sub: "Audit trail stopped (possible attack)",
    severity: "CRITICAL", mode: "Auto-remediate",
    desc: "Someone stops CloudTrail — a classic attacker move to hide tracks. The guardrail restarts logging and raises a forensic alert.",
    trigger: "StopLogging",
    steps: ["CloudTrail logs StopLogging (last event before silence)", "EventBridge triggers Lambda", "Lambda checks trail status — IsLogging=false", "Lambda restarts logging immediately", "CRITICAL forensic alert sent", "Incident response: investigate who called StopLogging"],
    logs: [
      ["crit",  "[EVENT] StopLogging trail=security-guardrail-lab-trail"],
      ["crit",  "[DETECT] CloudTrail logging is DISABLED"],
      ["info",  "[ACTION] StartLogging trail=security-guardrail-lab-trail"],
      ["ok",    "[REMEDIATION] Logging restarted — IsLogging=true"],
      ["crit",  "🚨 CRITICAL: CloudTrail Disabled — investigate StopLogging caller for forensics"],
    ],
    verify: "aws cloudtrail get-trail-status --name security-guardrail-lab-trail",
  },
];

const GUARDRAILS = [
  { t: "Public S3 Detection", d: "Instantly detects and locks down publicly accessible buckets with Block Public Access.", mode: "auto", sev: "CRITICAL", res: "S3" },
  { t: "Encryption Enforcement", d: "Enables AES-256 default encryption on any non-compliant bucket.", mode: "auto", sev: "HIGH", res: "S3" },
  { t: "IAM Policy Validation", d: "Flags overly permissive wildcard permissions (s3:* on *) for human review.", mode: "alert", sev: "HIGH", res: "IAM" },
  { t: "Security Group Hardening", d: "Alerts on 0.0.0.0/0 inbound rules on sensitive ports like SSH.", mode: "alert", sev: "CRITICAL", res: "EC2" },
  { t: "Versioning Enforcement", d: "Turns on S3 versioning to protect against deletes and overwrites.", mode: "auto", sev: "MEDIUM", res: "S3" },
  { t: "CloudTrail Watchdog", d: "Detects disabled audit logging and restarts it automatically.", mode: "auto", sev: "CRITICAL", res: "CloudTrail" },
];

const CHECKLIST = [
  "S3 Public Access — create public bucket, verify block",
  "S3 Encryption — create unencrypted bucket, verify AES-256",
  "S3 Versioning — create bucket without versioning, verify enabled",
  "IAM Wildcards — create overly permissive policy, verify alert",
  "Security Groups — open SSH to 0.0.0.0/0, verify alert",
  "CloudTrail Logging — stop CloudTrail, verify auto-restart",
];

const FEED_POOL = [
  ["info", "CloudTrail: CreateBucket bucket=prod-backups-…"],
  ["ok", "Lambda: public access blocked on prod-backups-…"],
  ["info", "CloudTrail: PutBucketEncryption bucket=analytics-…"],
  ["ok", "Lambda: AES-256 encryption enabled"],
  ["warn", "CloudTrail: CreatePolicy policy=RiskyS3Policy"],
  ["crit", "Lambda: WildcardPermission detected — alert sent"],
  ["info", "CloudTrail: AuthorizeSecurityGroupIngress sg-0abc…"],
  ["warn", "Lambda: SSH open to 0.0.0.0/0 — alert sent"],
  ["ok", "SNS: security alert delivered to team"],
  ["ok", "CloudWatch: remediation logged (compliance trail)"],
];

let current = SCENARIOS[0];
let running = false;

// --- render guardrails ---
document.getElementById("guardrail-grid").innerHTML = GUARDRAILS.map(g => `
  <div class="gcard">
    <h3>${g.t}</h3><p>${g.d}</p>
    <div class="row">
      <span class="pill ${g.mode === "auto" ? "auto" : "alert"}">${g.mode === "auto" ? "⚙️ AUTO-FIX" : "🔔 ALERT ONLY"}</span>
      <span class="pill ${g.sev === "CRITICAL" ? "crit" : g.sev === "HIGH" ? "high" : "med"}">${g.sev}</span>
      <span class="pill">${g.res}</span>
    </div>
  </div>`).join("");

// --- render scenario list ---
const listEl = document.getElementById("scenario-list");
listEl.innerHTML = SCENARIOS.map((s, i) => `
  <button class="scenario-btn ${i === 0 ? "active" : ""}" data-i="${i}">
    <span class="s-title">${s.id}. ${s.title}</span>
    <span class="s-sub">${s.sub}</span>
  </button>`).join("");

function selectScenario(i) {
  current = SCENARIOS[i];
  document.querySelectorAll(".scenario-btn").forEach((b, j) => b.classList.toggle("active", j === i));
  document.getElementById("sim-title").textContent = `${current.id}. ${current.title}`;
  document.getElementById("sim-desc").textContent = current.desc;
  const sev = document.getElementById("sim-severity");
  sev.textContent = current.severity;
  sev.className = "sev " + current.severity.toLowerCase();
  document.getElementById("sim-trigger").textContent = current.trigger;
  document.getElementById("sim-mode").textContent = current.mode;
  document.getElementById("verify-cmd").textContent = current.verify;
  document.getElementById("sim-steps").innerHTML = current.steps.map(s => `<li>${s}</li>`).join("");
  document.getElementById("term-body").textContent = "Press Run Simulation to replay the guardrail workflow…";
}
listEl.addEventListener("click", e => {
  const btn = e.target.closest(".scenario-btn");
  if (btn) selectScenario(+btn.dataset.i);
});

// --- run simulation ---
const wait = ms => new Promise(r => setTimeout(r, ms));
document.getElementById("run-btn").addEventListener("click", async () => {
  if (running) return;
  running = true;
  const btn = document.getElementById("run-btn");
  btn.textContent = "⏳ Running…"; btn.disabled = true;
  const term = document.getElementById("term-body");
  const stepEls = [...document.querySelectorAll("#sim-steps li")];
  stepEls.forEach(li => li.className = "");
  term.innerHTML = "";
  const ts = () => new Date().toISOString().slice(11, 19);
  const perStep = Math.max(1, Math.floor(current.logs.length / current.steps.length));
  for (let i = 0; i < current.logs.length; i++) {
    const stepIdx = Math.min(current.steps.length - 1, Math.floor(i / perStep));
    stepEls.forEach((li, j) => {
      li.className = j < stepIdx ? "done" : j === stepIdx ? "active-step" : "";
    });
    const [cls, msg] = current.logs[i];
    const line = document.createElement("div");
    line.innerHTML = `<span class="t" style="color:#7d90b3">[${ts()}]</span> <span class="${cls}"></span>`;
    line.querySelector("span:last-child").textContent = msg;
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
    await wait(650);
  }
  stepEls.forEach(li => li.className = "done");
  const done = document.createElement("div");
  done.innerHTML = `<span class="ok">✔ Simulation complete — ${current.mode === "Auto-remediate" ? "drift auto-fixed" : "security team alerted"}.</span>`;
  term.appendChild(done);
  btn.textContent = "▶ Run Simulation"; btn.disabled = false;
  running = false;
});

// --- copy buttons ---
document.addEventListener("click", e => {
  const b = e.target.closest("[data-copy-target]");
  if (!b) return;
  const text = document.getElementById(b.dataset.copyTarget).textContent;
  navigator.clipboard?.writeText(text).then(() => {
    b.textContent = "Copied ✓"; setTimeout(() => b.textContent = "Copy", 1500);
  });
});

// --- tabs ---
document.querySelectorAll(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t === tab));
    document.getElementById("tab-local").classList.toggle("hidden", tab.dataset.tab !== "local");
    document.getElementById("tab-aws").classList.toggle("hidden", tab.dataset.tab !== "aws");
  });
});

// --- checklist ---
const cl = document.getElementById("checklist");
cl.innerHTML = CHECKLIST.map((c, i) => `
  <li><input type="checkbox" id="chk-${i}"><label for="chk-${i}">${c}</label></li>`).join("");
cl.addEventListener("change", () => {
  const boxes = [...cl.querySelectorAll("input")];
  const done = boxes.filter(b => b.checked).length;
  document.getElementById("progress-fill").style.width = (done / boxes.length * 100) + "%";
  document.getElementById("check-progress").textContent = `${done} / ${boxes.length} done`;
  boxes.forEach(b => b.closest("li").classList.toggle("done-item", b.checked));
});

// --- animated counters ---
document.querySelectorAll(".stat .num[data-count]").forEach(el => {
  const target = +el.dataset.count; let n = 0;
  const iv = setInterval(() => { n++; el.textContent = n; if (n >= target) clearInterval(iv); }, 160);
});

// --- live feed ---
const feed = document.getElementById("feed");
let feedIdx = 0;
function pushFeed() {
  const [cls, msg] = FEED_POOL[feedIdx++ % FEED_POOL.length];
  const div = document.createElement("div");
  div.innerHTML = `<span class="t">[${new Date().toISOString().slice(11, 19)}]</span> <span class="${cls}"></span>`;
  div.querySelector("span:last-child").textContent = msg;
  feed.prepend(div);
  while (feed.children.length > 5) feed.lastChild.remove();
}
pushFeed(); pushFeed(); pushFeed();
setInterval(pushFeed, 2600);

selectScenario(0);
