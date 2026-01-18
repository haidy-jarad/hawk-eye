# 🦅 Hawk Eye - Project Structure

## Directory Tree

```
hawk-eye/
│
├── 📁 public/                      # Web root (point Apache here)
│   ├── 📄 index.php               # ⭐ Main dashboard interface
│   ├── 📄 .htaccess               # Apache security & rewrite rules
│   │
│   ├── 📁 api/                    # API endpoints
│   │   ├── 📄 alerts.php          # ⭐ POST /api/alerts (receive Falco alerts)
│   │   └── 📄 alert-details.php   # GET /api/alert-details?id=X (modal data)
│   │
│   └── 📁 assets/                 # Static resources
│       ├── 📁 css/
│       │   └── 📄 style.css       # ⭐ Custom animations & styles
│       └── 📁 js/
│           └── 📄 dashboard.js    # ⭐ Frontend interactions
│
├── 📁 src/                         # PHP backend source
│   ├── 📄 config.php              # Database connection setup
│   ├── 📄 env.php                 # Environment variable loader
│   └── 📄 functions.php           # Helper functions (HMAC, parsing, etc.)
│
├── 📄 database.sql                # ⭐ Database schema + 6 sample alerts
├── 📄 .env.example                # Environment template (copy to .env)
├── 📄 .gitignore                  # Git ignore rules
├── 📄 README.md                   # ⭐ Full documentation
├── 📄 QUICKSTART.md               # ⭐ 5-minute setup guide
├── 📄 PROJECT_STRUCTURE.md        # This file
└── 📄 test-api.php                # ⭐ API testing script
```

## 🎯 Key Files Explained

### Frontend (Public)

#### **public/index.php** (Main Dashboard)
- **Purpose**: Primary user interface for viewing alerts
- **Features**:
  - Statistics cards (Total, Critical, Warnings, Last 24h)
  - Advanced filtering (search, priority, container, date range)
  - Paginated alert table
  - Alert detail modal
  - Auto-refresh capability
- **Stack**: PHP 8 + Tailwind CSS + Vanilla JS
- **Design**: Dark theme with brand colors (#033D20, #B3C4BC, #000000)

#### **public/assets/css/style.css**
- **Purpose**: Custom styles and animations
- **Contains**:
  - Hover effects and micro-interactions
  - Loading shimmer animations
  - Pulse effects for critical alerts
  - Modal slide-in animations
  - Counter number animations
  - Smooth transitions
  - Custom scrollbar styling

#### **public/assets/js/dashboard.js**
- **Purpose**: Frontend interactivity
- **Features**:
  - Counter animations
  - Modal open/close
  - Alert detail fetching
  - Copy to clipboard
  - Keyboard shortcuts (ESC, R)
  - Auto-refresh (optional)
  - Timestamp updates

### Backend (API)

#### **public/api/alerts.php**
- **Purpose**: Receive alerts from Falco Sidekick
- **Method**: POST
- **Security**:
  - HMAC SHA-256 signature verification
  - IP allowlist check
  - JSON validation
- **Process**:
  1. Verify signature and IP
  2. Parse Falco JSON payload
  3. Extract fields (priority, rule, container, etc.)
  4. Insert into MySQL database
  5. Return success response

#### **public/api/alert-details.php**
- **Purpose**: Fetch single alert for modal display
- **Method**: GET
- **Parameter**: `id` (alert ID)
- **Returns**: Full alert object including raw JSON

### Core PHP

#### **src/config.php**
- **Purpose**: Database connection management
- **Features**:
  - PDO connection with error handling
  - Connection pooling (static variable)
  - Character set UTF-8
  - Prepared statement defaults

#### **src/env.php**
- **Purpose**: Load and parse .env file
- **Functions**:
  - `loadEnv($path)` - Parse .env file
  - `env($key, $default)` - Get environment variable

#### **src/functions.php**
- **Purpose**: Shared helper functions
- **Functions**:
  - `verifySignature()` - HMAC validation
  - `isIpAllowed()` - IP allowlist check
  - `getClientIp()` - Extract client IP
  - `parseFalcoAlert()` - Parse Falco JSON
  - `insertAlert()` - Store in database
  - `getPriorityColor()` - Badge styling
  - `e()` - HTML escape for XSS prevention

### Configuration

#### **.env.example → .env**
```ini
# Database
DB_HOST=localhost
DB_NAME=hawk_eye
DB_USER=root
DB_PASS=

# Security
SHARED_SECRET=your-secret-here
ALLOWED_IPS=127.0.0.1,::1

# App
APP_ENV=production
TIMEZONE=UTC
```

#### **database.sql**
- **Purpose**: Database setup
- **Contains**:
  - Database creation
  - `alerts` table schema
  - Indexes for performance
  - 6 sample alerts for testing

### Documentation

#### **README.md**
- Complete documentation
- Installation guide
- API reference
- Testing instructions
- Security considerations
- Troubleshooting

#### **QUICKSTART.md**
- 5-minute setup guide
- Quick testing commands
- Common issues
- Production checklist

#### **test-api.php**
- Automated API testing
- Sends 3 test alerts
- HMAC signature generation
- Success/error reporting

## 🔄 Data Flow

### 1. Alert Reception
```
Falco Sidekick → POST /api/alerts
                 ├─ Verify IP allowlist
                 ├─ Verify HMAC signature
                 ├─ Parse JSON payload
                 ├─ Extract fields
                 └─ Insert into MySQL
```

### 2. Dashboard Display
```
User → http://localhost/hawk-eye/public/
       ├─ Load statistics (COUNT queries)
       ├─ Load alerts (SELECT with filters)
       ├─ Render table with pagination
       └─ Enable search/filter forms
```

### 3. Alert Details
```
User clicks eye icon → JavaScript calls /api/alert-details.php?id=X
                       ├─ Fetch full alert from database
                       ├─ Return JSON
                       ├─ JavaScript renders modal
                       └─ Display formatted data + raw JSON
```

## 🎨 Design System

### Colors
- **Primary**: `#033D20` (Deep Forest Green)
- **Secondary**: `#B3C4BC` (Sage Green)
- **Dark**: `#000000` (Pure Black)

### Priority Badges
- **Critical/Emergency**: Red (`bg-red-700`)
- **Error**: Orange (`bg-orange-600`)
- **Warning**: Yellow (`bg-yellow-600`)
- **Notice**: Blue (`bg-blue-600`)

### Typography
- **Headings**: Bold, uppercase tracking
- **Body**: Regular, readable contrast
- **Code**: Monospace for commands/paths

### Animations
- **Duration**: 200-600ms
- **Easing**: Cubic bezier (smooth)
- **Effects**: Scale, fade, slide, pulse

## 🔐 Security Layers

1. **HMAC Signature**: Validates request authenticity
2. **IP Allowlist**: Restricts API access
3. **SQL Injection**: PDO prepared statements
4. **XSS Prevention**: HTML escaping (`e()` function)
5. **CSRF**: POST endpoints only for mutations
6. **Headers**: Security headers in `.htaccess`
7. **Secrets**: Environment variables (not in code)

## 📊 Database Schema

```sql
alerts
├── id (INT, PK, AUTO_INCREMENT)
├── ts (DATETIME) ← Event timestamp
├── priority (VARCHAR) ← Critical/Warning/etc.
├── rule (VARCHAR) ← Rule name
├── container (VARCHAR) ← Container name
├── user (VARCHAR) ← Username
├── file (VARCHAR) ← File path
├── cmdline (TEXT) ← Command executed
├── raw_json (JSON) ← Full Falco payload
├── created_at (TIMESTAMP) ← Record creation
└── Indexes on: ts, priority, container, rule
```

## 🚀 Deployment Checklist

### Development
- [x] Copy to `/xampp/htdocs/hawk-eye`
- [x] Create `.env` from `.env.example`
- [x] Import `database.sql`
- [x] Access `http://localhost/hawk-eye/public/`

### Production
- [ ] Strong `SHARED_SECRET` (32+ chars)
- [ ] Restrict `ALLOWED_IPS`
- [ ] Enable HTTPS (uncomment in `.htaccess`)
- [ ] Use strong DB password
- [ ] Set `APP_ENV=production`
- [ ] Disable PHP `display_errors`
- [ ] Enable error logging
- [ ] Setup automated backups
- [ ] Configure virtual host (point to `public/`)

## 📈 Performance

- **Pagination**: 20 alerts per page (configurable)
- **Indexes**: On frequently queried columns
- **AJAX**: Modal loads data on-demand
- **Caching**: Browser caching for assets
- **Compression**: Gzip enabled in `.htaccess`

## 🎓 Learning Path

1. **Start here**: `QUICKSTART.md`
2. **Test API**: `test-api.php`
3. **Explore UI**: `public/index.php`
4. **Study API**: `public/api/alerts.php`
5. **Customize**: `public/assets/css/style.css`
6. **Extend**: Add features to `src/functions.php`

## 🔧 Extension Ideas

- [ ] Email notifications for critical alerts
- [ ] Slack/Discord webhooks
- [ ] Alert acknowledgment system
- [ ] Multi-user with authentication
- [ ] Alert correlation and grouping
- [ ] Export to CSV/JSON
- [ ] Real-time WebSocket updates
- [ ] Alert rules management UI
- [ ] Incident response workflow
- [ ] Integration with ticketing systems

---

**Built for security professionals** 🛡️
