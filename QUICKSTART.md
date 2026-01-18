# 🦅 Hawk Eye - Quick Start Guide

## 5-Minute Setup

### Step 1: Copy to XAMPP

```bash
# Move hawk-eye folder to XAMPP htdocs
cp -r hawk-eye /xampp/htdocs/
```

### Step 2: Configure Environment

```bash
cd /xampp/htdocs/hawk-eye
cp .env.example .env
```

Edit `.env`:

```ini
DB_NAME=hawk_eye
DB_USER=root
DB_PASS=
SHARED_SECRET=CHANGE_ME
```

### Step 3: Import Database

```bash
# Option A: Command line
mysql -u root -p < database.sql

# Option B: phpMyAdmin
# 1. Open http://localhost/phpmyadmin
# 2. Import database.sql
```

### Step 4: Access Dashboard

```
http://localhost/hawk-eye/public/
```

## 🧪 Test the API

### With HMAC (production)

```bash
SECRET="CHANGE_ME"
PAYLOAD='{"output":"Secure Test","priority":"Critical","rule":"HMAC Test","time":"2025-10-18T12:00:00.000000000Z","output_fields":{"container.name":"secure","user.name":"admin","proc.cmdline":"test","fd.name":"/secure"}}'
SIGNATURE="sha256=$(echo -n "$PAYLOAD" | openssl dgst -sha256 -hmac "$SECRET" | cut -d' ' -f2)"

curl -X POST http://localhost/hawk-eye/public/api/alerts \
  -H "Content-Type: application/json" \
  -H "X-Signature: $SIGNATURE" \
  -d "$PAYLOAD"
```

## ✅ Verify Installation

1. **Dashboard loads**: http://localhost/hawk-eye/public/
2. **Sample data visible**: 6 alerts should appear
3. **Filters work**: Try searching and filtering
4. **Modal opens**: Click eye icon on any alert
5. **API responds**: Test curl command above

## 🎨 Dashboard Features

- **Statistics**: Total, Critical, Warnings, Last 24h
- **Search**: Rule, command, file paths
- **Filters**: Priority, Container, Date range
- **Pagination**: 20 alerts per page
- **Auto-refresh**: Press "Refresh" button
- **Alert Details**: Click eye icon to view full JSON

## 🔐 Production Checklist

Before deploying:

- [ ] Change `SHARED_SECRET` to strong random value
- [ ] Set `ALLOWED_IPS` to restrict access
- [ ] Enable HTTPS
- [ ] Use strong database password
- [ ] Set `APP_ENV=production`
- [ ] Test HMAC signature validation
- [ ] Enable error logging
- [ ] Setup database backups

## 🐛 Common Issues

**Can't connect to database?**

- Start XAMPP MySQL service
- Check credentials in `.env`
- Import `database.sql`

**404 on dashboard?**

- Access: `http://localhost/hawk-eye/public/`
- NOT: `http://localhost/hawk-eye/`

**Signature validation failing?**

- Use exact same secret in `.env` and curl
- No extra spaces in payload
- Header format: `X-Signature: sha256=<hash>`

**No alerts showing?**

- Import `database.sql` for sample data
- Check PHP error logs
- Verify database connection

## 📱 Next Steps

1. **Customize colors**: Edit Tailwind config in `public/index.php`
2. **Add auto-refresh**: Uncomment in `public/assets/js/dashboard.js`
3. **Configure Falco Sidekick**: Point webhook to `/api/alerts`
4. **Monitor logs**: Check Apache error logs for issues
5. **Secure API**: Enable HMAC and IP allowlist

## 🆘 Need Help?

Check the full `README.md` for detailed documentation.

---

**Time to first alert: < 5 minutes** ⚡
