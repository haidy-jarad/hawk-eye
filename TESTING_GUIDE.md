# 🧪 Hawk Eye - Testing Guide

## Complete Testing Workflow

### Prerequisites

✅ XAMPP running (Apache + MySQL)
✅ Database imported from `database.sql`
✅ `.env` file configured (copy from `.env.example`)
✅ Dashboard accessible at `http://localhost/hawk-eye/public/`

---

## Test 1: View Sample Data

**Goal**: Verify dashboard displays pre-loaded alerts

### Steps:

1. Open browser: `http://localhost/hawk-eye/public/`
2. You should see:
   - **Statistics Cards**: Total=6, Critical=2, Warnings=2, Last 24h=6
   - **Alert Table**: 6 sample alerts
   - **Filters**: Search, priority, container, date range

### Expected Result:

```
✅ Dashboard loads with dark theme
✅ 6 alerts visible in table
✅ Statistics show correct counts
✅ Filters are interactive
✅ Click eye icon opens modal
```

---

## Test 2: Search & Filter

### A. Text Search

1. Enter "Unauthorized" in search box
2. Click "Apply Filters"
3. Should show 1 alert: "Unauthorized process execution"

### B. Priority Filter

1. Select "Critical" from priority dropdown
2. Click "Apply Filters"
3. Should show 2 critical alerts

### C. Container Filter

1. Enter "web-app" in container field
2. Click "Apply Filters"
3. Should show 2 alerts from web-app containers

### D. Date Range

1. Set "From Date" to today
2. Click "Apply Filters"
3. Should show all 6 recent alerts

### E. Clear Filters

1. Click "Clear" button
2. Should return to showing all alerts

---

## Test 3: Alert Details Modal

### Steps:

1. Click eye icon on any alert
2. Modal should slide in with:
   - Priority badge (color-coded)
   - Rule name
   - Container and user info
   - Command line (if available)
   - Raw JSON payload

### Interactions:

- Click "Copy JSON" → Should copy to clipboard
- Press ESC key → Modal closes
- Click outside modal → Modal closes
- Click "Close" button → Modal closes

---

## Test 4: API - Without HMAC (Development)

**Setup**: Remove or leave `SHARED_SECRET` empty in `.env`

### PowerShell (Windows):

```powershell
$body = @{
    output = "Test Alert - PowerShell"
    priority = "Warning"
    rule = "PowerShell Test Rule"
    time = (Get-Date -Format "yyyy-MM-ddTHH:mm:ss.000000000Z")
    output_fields = @{
        "container.name" = "test-container"
        "user.name" = "testuser"
        "proc.cmdline" = "powershell test.ps1"
        "fd.name" = "/test/file"
    }
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost/hawk-eye/public/api/alerts" `
    -Method POST `
    -Body $body `
    -ContentType "application/json"
```

### Git Bash / WSL (Windows):

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -d '{
    "output": "Test Alert - Bash",
    "priority": "Error",
    "rule": "Bash Test Rule",
    "time": "2025-10-18T12:00:00.000000000Z",
    "output_fields": {
      "container.name": "bash-test",
      "user.name": "root",
      "proc.cmdline": "bash test.sh",
      "fd.name": "/usr/bin/bash"
    }
  }'
```

### Expected Response:

```json
{
  "success": true,
  "id": 7,
  "message": "Alert received and stored"
}
```

### Verify:

1. Refresh dashboard
2. New alert should appear at top of table
3. Click to view details

---

## Test 5: API - With HMAC (Production)

**Setup**: Set `SHARED_SECRET=CHANGE_ME` in `.env`

### Using PHP Test Script (Recommended):

```bash
# From hawk-eye directory
php test-api.php
```

**Expected Output:**

```
🦅 Hawk Eye API Test Script
==========================

API URL: http://localhost/hawk-eye/public/api/alerts
Secret: ***************

Test Alert #1: Critical - Unauthorized root access
------------------------------------------------------------
Payload: {"output":"Critical: Unauthorized root access detected...
Signature: sha256=a1b2c3d4e5f6...
✅ Status: 201
Response: {"success":true,"id":8,"message":"Alert received and stored"}
✓ Alert stored successfully (ID: 8)

Test Alert #2: Warning - Outbound connection to suspicious IP
------------------------------------------------------------
...
```

### Manual HMAC Test (Git Bash):

```bash
SECRET="CHANGE_ME"
PAYLOAD='{"output":"HMAC Test","priority":"Critical","rule":"Manual HMAC Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{"container.name":"hmac-test","user.name":"admin","proc.cmdline":"test","fd.name":"/test"}}'
SIGNATURE="sha256=$(echo -n "$PAYLOAD" | openssl dgst -sha256 -hmac "$SECRET" | cut -d' ' -f2)"

echo "Signature: $SIGNATURE"

curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -H "X-Signature: $SIGNATURE" \
  -d "$PAYLOAD"
```

### Expected Response:

```json
{ "success": true, "id": 9, "message": "Alert received and stored" }
```

---

## Test 6: HMAC Validation (Security)

**Goal**: Verify that invalid signatures are rejected

### Test A: Wrong Signature

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -H "X-Signature: sha256=invalid123456789" \
  -d '{"output":"Should Fail","priority":"Notice","rule":"Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{}}'
```

**Expected**: `401 Unauthorized` + `{"error":"Invalid signature"}`

### Test B: Missing Signature

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -d '{"output":"Should Fail","priority":"Notice","rule":"Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{}}'
```

**Expected**: `401 Unauthorized` + `{"error":"Missing signature"}`

### Test C: Modified Payload

```bash
# Generate signature for one payload
SECRET="CHANGE_ME"
PAYLOAD1='{"output":"Original","priority":"Notice","rule":"Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{}}'
SIGNATURE=$(echo -n "$PAYLOAD1" | openssl dgst -sha256 -hmac "$SECRET" | cut -d' ' -f2)

# Send different payload with same signature
PAYLOAD2='{"output":"Modified","priority":"Critical","rule":"Hacked","time":"2025-10-18T12:00:00.000000000Z","output_fields":{}}'

curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -H "X-Signature: sha256=$SIGNATURE" \
  -d "$PAYLOAD2"
```

**Expected**: `401 Unauthorized` + `{"error":"Invalid signature"}`

---

## Test 7: IP Allowlist (Security)

**Setup**: Set `ALLOWED_IPS=127.0.0.1` in `.env`

### Test from Localhost (Should Work):

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -d '{"output":"From localhost","priority":"Notice","rule":"Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{}}'
```

**Expected**: `201 Created` (success)

### Test from Remote IP (Simulate):

```bash
# This would be blocked if coming from non-allowlisted IP
# Test by temporarily removing 127.0.0.1 from ALLOWED_IPS
```

**Expected**: `403 Forbidden` + `{"error":"Forbidden"}`

---

## Test 8: Error Handling

### A. Invalid JSON

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -d 'not valid json{}'
```

**Expected**: `400 Bad Request` + `{"error":"Invalid JSON payload"}`

### B. Empty Body

```bash
curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -d ''
```

**Expected**: `400 Bad Request` + `{"error":"Empty request body"}`

### C. Wrong HTTP Method

```bash
curl -X GET http://localhost/hawk-eye/public/api/alerts
```

**Expected**: `405 Method Not Allowed` + `{"error":"Method not allowed"}`

---

## Test 9: Performance

### Load Test (100 Alerts):

```bash
# Bash script
for i in {1..100}; do
  curl -s -X POST http://localhost/hawk-eye/public/api/alerts \
    -H "Content-Type: application/json" \
    -d "{\"output\":\"Load test $i\",\"priority\":\"Notice\",\"rule\":\"Load Test\",\"time\":\"2025-10-18T12:00:00.000000000Z\",\"output_fields\":{\"container.name\":\"load-test-$i\"}}"
  echo " - Alert $i sent"
done
```

### Verify:

1. All 100 alerts inserted
2. Dashboard paginates correctly
3. Search/filter remains responsive
4. Database query performance acceptable

---

## Test 10: UI Interactions

### A. Keyboard Shortcuts

- Press `R` → Page refreshes
- Press `ESC` with modal open → Modal closes

### B. Animations

- Hover over statistic cards → Lift effect
- Hover over table rows → Highlight
- Hover over buttons → Scale effect
- Counter numbers → Count-up animation

### C. Responsive Design

1. Resize browser window
2. Test on mobile viewport (F12 → Device Toolbar)
3. Verify layout adapts

### D. Auto-Refresh (Optional)

1. Uncomment `enableAutoRefresh(30)` in `dashboard.js`
2. Save and refresh page
3. Page should auto-refresh every 30 seconds

---

## Test 11: Database Verification

### Check Alert Count:

```sql
-- Via phpMyAdmin or MySQL CLI
SELECT COUNT(*) FROM alerts;
```

### View Recent Alerts:

```sql
SELECT id, ts, priority, rule, container
FROM alerts
ORDER BY ts DESC
LIMIT 10;
```

### Check Indexes:

```sql
SHOW INDEXES FROM alerts;
```

**Expected**: Indexes on `ts`, `priority`, `container`, `rule`

---

## Test 12: Log Verification

### Check Apache Error Log:

```
Location: C:\xampp\apache\logs\error.log (Windows)
         /opt/lampp/logs/error_log (Debian)

```

### Look for:

- `Alert stored successfully` (on success)
- `Alert rejected` (on validation failures)
- No PHP errors or warnings

---

## Troubleshooting Common Issues

### ❌ Database Connection Failed

**Solution**: Check MySQL running, verify `.env` credentials

### ❌ 404 Not Found

**Solution**: Access `http://localhost/hawk-eye/public/` (not `/hawk-eye/`)

### ❌ HMAC Validation Failing

**Solution**:

- Match exact `SHARED_SECRET` in `.env`
- No extra spaces in JSON payload
- Use `echo -n` (no newline) for signature generation

### ❌ No Alerts Showing

**Solution**:

- Re-import `database.sql`
- Check PHP error logs
- Verify database connection

### ❌ Modal Not Opening

**Solution**:

- Check browser console for JS errors
- Verify `/api/alert-details.php` accessible
- Test with different alert ID

---

## Success Criteria Checklist

- [ ] Dashboard loads with sample data (6 alerts)
- [ ] Statistics cards show correct counts
- [ ] Search and filters work
- [ ] Pagination functions correctly
- [ ] Modal opens and displays alert details
- [ ] Copy JSON to clipboard works
- [ ] API accepts POST requests without HMAC
- [ ] API validates HMAC signatures when enabled
- [ ] Invalid signatures are rejected (401)
- [ ] IP allowlist blocks unauthorized IPs
- [ ] Error messages are clear and helpful
- [ ] Animations and transitions are smooth
- [ ] Responsive design works on mobile
- [ ] No JavaScript console errors
- [ ] No PHP errors in Apache logs

---

## Next Steps After Testing

1. ✅ All tests pass → **Ready for production**
2. 🔒 Enable HMAC (`SHARED_SECRET` in `.env`)
3. 🛡️ Set `ALLOWED_IPS` to Falco server IP
4. 🌐 Configure virtual host (point to `public/`)
5. 🔐 Enable HTTPS
6. 📊 Configure Falco Sidekick webhook
7. 🎨 Customize brand colors (optional)
8. 🔔 Add notification integrations (optional)

---

**Happy Testing! 🧪**
