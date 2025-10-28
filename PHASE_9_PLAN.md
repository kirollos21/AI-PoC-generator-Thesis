# Phase 9: Admin Dashboard, User Management & Advanced Analytics

**Status**: 🚧 In Progress
**Priority**: High
**Estimated Time**: 3-4 hours
**Phase Type**: Enterprise Platform Features

---

## Overview

Phase 9 completes the enterprise platform transformation by adding a comprehensive admin dashboard, full user authentication with RBAC, advanced analytics, and system management capabilities. This phase makes the POC Generator a complete multi-user platform.

## Goals

1. **Admin Dashboard UI**
   - Modern web interface for system administration
   - Real-time metrics visualization
   - User management interface
   - API key management
   - System configuration
   - Audit log viewer

2. **User Authentication System**
   - JWT-based authentication
   - Password hashing (bcrypt)
   - User registration and login
   - Password reset flow
   - Session management

3. **Role-Based Access Control (RBAC)**
   - Multiple user roles (Admin, Power User, User, Viewer)
   - Granular permissions
   - Resource-level access control
   - Organization/team support

4. **Advanced Analytics Service**
   - Vulnerability trend analysis
   - Success rate analytics
   - Cost tracking and forecasting
   - Pattern effectiveness insights
   - Performance analytics

5. **System Management**
   - Configuration management UI
   - Database migration interface
   - Environment pool monitoring
   - Cache management
   - Background job monitoring

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Admin Dashboard                        │
│  ┌──────────┬──────────┬──────────┬──────────────────┐ │
│  │ Users    │ API Keys │ Config   │ Analytics        │ │
│  │ Mgmt     │ Mgmt     │ Mgmt     │ Dashboard        │ │
│  └──────────┴──────────┴──────────┴──────────────────┘ │
│  ┌──────────┬──────────┬──────────┬──────────────────┐ │
│  │ Audit    │ System   │ Env Pool │ Background       │ │
│  │ Logs     │ Health   │ Monitor  │ Jobs             │ │
│  └──────────┴──────────┴──────────┴──────────────────┘ │
└─────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────┐
│                   Auth & RBAC Layer                      │
│  ┌──────────┬──────────┬──────────┬──────────────────┐ │
│  │ JWT      │ Password │ Roles    │ Permissions      │ │
│  │ Auth     │ Mgmt     │          │                  │ │
│  └──────────┴──────────┴──────────┴──────────────────┘ │
└─────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────┐
│                  Analytics Service                       │
│  ┌──────────┬──────────┬──────────┬──────────────────┐ │
│  │ Trends   │ Success  │ Costs    │ Insights         │ │
│  │ Analysis │ Rates    │ Tracking │ Generator        │ │
│  └──────────┴──────────┴──────────┴──────────────────┘ │
└─────────────────────────────────────────────────────────┘
```

---

## Implementation Plan

### Step 1: User Authentication System (~45 minutes)

#### 1.1 User Model (`src/auth/models.py`)
**Lines of Code**: ~200

```python
class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(unique=True, index=True)
    username: Mapped[str] = mapped_column(unique=True, index=True)
    password_hash: Mapped[str]
    full_name: Mapped[str]
    role: Mapped[str]  # admin, power_user, user, viewer
    organization_id: Mapped[Optional[int]]
    is_active: Mapped[bool] = mapped_column(default=True)
    is_verified: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime]
    last_login: Mapped[Optional[datetime]]
    api_keys: Mapped[list["APIKey"]] = relationship(back_populates="user")

class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    created_at: Mapped[datetime]
    users: Mapped[list["User"]] = relationship()
```

#### 1.2 JWT Authentication (`src/auth/jwt_auth.py`)
**Lines of Code**: ~250

**Features**:
- JWT token generation (access + refresh tokens)
- Token validation and decoding
- Token refresh mechanism
- Automatic token expiration

```python
def create_access_token(user_id: int, role: str) -> str:
    """Create JWT access token (15 min expiry)."""

def create_refresh_token(user_id: int) -> str:
    """Create JWT refresh token (7 days expiry)."""

def verify_token(token: str) -> dict:
    """Verify and decode JWT token."""
```

#### 1.3 Password Management (`src/auth/password.py`)
**Lines of Code**: ~150

**Features**:
- Bcrypt password hashing
- Password strength validation
- Password reset token generation
- Secure password verification

#### 1.4 Auth Routes (`src/api/routes/auth.py`)
**Lines of Code**: ~300

**Endpoints**:
```
POST   /api/v1/auth/register      - Register new user
POST   /api/v1/auth/login         - Login and get tokens
POST   /api/v1/auth/refresh       - Refresh access token
POST   /api/v1/auth/logout        - Logout (invalidate tokens)
POST   /api/v1/auth/reset-password-request - Request password reset
POST   /api/v1/auth/reset-password - Reset password with token
GET    /api/v1/auth/me            - Get current user info
PUT    /api/v1/auth/me            - Update current user
```

---

### Step 2: Role-Based Access Control (~40 minutes)

#### 2.1 RBAC System (`src/auth/rbac.py`)
**Lines of Code**: ~350

**Roles**:
- **Admin**: Full system access, user management, configuration
- **Power User**: Create/manage workflows, view all reports, manage own API keys
- **User**: Create workflows, view own reports
- **Viewer**: Read-only access to reports

**Permissions**:
```python
class Permission(str, Enum):
    # Workflows
    WORKFLOW_CREATE = "workflow:create"
    WORKFLOW_VIEW_OWN = "workflow:view:own"
    WORKFLOW_VIEW_ALL = "workflow:view:all"
    WORKFLOW_DELETE_OWN = "workflow:delete:own"
    WORKFLOW_DELETE_ALL = "workflow:delete:all"

    # Reports
    REPORT_VIEW_OWN = "report:view:own"
    REPORT_VIEW_ALL = "report:view:all"
    REPORT_DELETE = "report:delete"

    # Admin
    ADMIN_ACCESS = "admin:access"
    USER_MANAGE = "user:manage"
    CONFIG_EDIT = "config:edit"
    API_KEY_MANAGE_OWN = "apikey:manage:own"
    API_KEY_MANAGE_ALL = "apikey:manage:all"
```

**Role-Permission Matrix**:
```python
ROLE_PERMISSIONS = {
    "admin": [ALL_PERMISSIONS],
    "power_user": [
        Permission.WORKFLOW_CREATE,
        Permission.WORKFLOW_VIEW_ALL,
        Permission.WORKFLOW_DELETE_OWN,
        Permission.REPORT_VIEW_ALL,
        Permission.API_KEY_MANAGE_OWN,
    ],
    "user": [
        Permission.WORKFLOW_CREATE,
        Permission.WORKFLOW_VIEW_OWN,
        Permission.WORKFLOW_DELETE_OWN,
        Permission.REPORT_VIEW_OWN,
        Permission.API_KEY_MANAGE_OWN,
    ],
    "viewer": [
        Permission.WORKFLOW_VIEW_OWN,
        Permission.REPORT_VIEW_OWN,
    ],
}
```

**Usage**:
```python
from src.auth.rbac import require_permission

@router.post("/workflows", dependencies=[Security(require_permission("workflow:create"))])
async def create_workflow(...):
    pass
```

#### 2.2 Auth Middleware (`src/api/middleware/auth.py`)
**Lines of Code**: ~200

**Features**:
- JWT token extraction from headers
- User authentication on each request
- Role/permission checking
- Request context with current user

---

### Step 3: Advanced Analytics Service (~50 minutes)

#### 3.1 Analytics Engine (`src/analytics/analytics_engine.py`)
**Lines of Code**: ~500

**Features**:
```python
class AnalyticsEngine:
    async def get_vulnerability_trends(
        self,
        period: str = "30d",
        group_by: str = "day"
    ) -> TrendData:
        """Get CVE processing trends over time."""

    async def get_success_rate_analysis(
        self,
        breakdown_by: str = "vulnerability_type"
    ) -> SuccessRateData:
        """Analyze success rates by various dimensions."""

    async def get_cost_analysis(
        self,
        start_date: datetime,
        end_date: datetime
    ) -> CostReport:
        """Analyze LLM API costs and resource usage."""

    async def get_pattern_effectiveness(self) -> list[PatternStats]:
        """Analyze which patterns are most effective."""

    async def get_performance_insights(self) -> PerformanceInsights:
        """Generate performance insights and recommendations."""

    async def forecast_costs(
        self,
        horizon_days: int = 30
    ) -> CostForecast:
        """Forecast future costs based on usage trends."""
```

#### 3.2 Analytics Models (`src/analytics/models.py`)
**Lines of Code**: ~200

```python
class TrendData(BaseModel):
    period: str
    data_points: list[DataPoint]
    total: int
    average: float

class SuccessRateData(BaseModel):
    overall_rate: float
    by_type: dict[str, float]
    trend: list[float]

class CostReport(BaseModel):
    total_cost: float
    cost_by_provider: dict[str, float]
    cost_per_cve: float
    projections: dict[str, float]
```

#### 3.3 Analytics API Routes (`src/api/routes/analytics.py`)
**Lines of Code**: ~300

**Endpoints**:
```
GET /api/v1/analytics/trends                 - Vulnerability trends
GET /api/v1/analytics/success-rates          - Success rate analysis
GET /api/v1/analytics/costs                  - Cost analysis
GET /api/v1/analytics/patterns               - Pattern effectiveness
GET /api/v1/analytics/insights               - AI-powered insights
GET /api/v1/analytics/forecasts              - Cost forecasts
GET /api/v1/analytics/performance            - Performance metrics
```

---

### Step 4: Admin Dashboard UI (~60 minutes)

#### 4.1 Admin Dashboard Structure
```
src/ui/admin/
├── index.html              # Main dashboard
├── users.html             # User management
├── api-keys.html          # API key management
├── config.html            # System configuration
├── analytics.html         # Analytics dashboard
├── health.html            # System health
├── audit.html             # Audit logs
├── static/
│   ├── css/
│   │   └── admin.css      # Admin styling (~400 LOC)
│   └── js/
│       ├── admin.js       # Core admin JS (~300 LOC)
│       ├── users.js       # User management (~200 LOC)
│       ├── analytics.js   # Analytics charts (~250 LOC)
│       └── charts.js      # Chart.js wrapper (~150 LOC)
```

#### 4.2 Dashboard Pages

**Main Dashboard** (`admin/index.html` - ~200 LOC):
- System overview cards (users, workflows, success rate, costs)
- Recent activity feed
- Quick actions
- System health indicators
- Real-time metrics graphs

**User Management** (`admin/users.html` - ~250 LOC):
- User list with search/filter
- Create/edit user forms
- Role assignment
- User activity logs
- Bulk actions

**API Key Management** (`admin/api-keys.html` - ~200 LOC):
- API key list for all users
- Generate new keys
- Revoke keys
- Usage statistics per key
- Rate limit configuration

**System Configuration** (`admin/config.html` - ~200 LOC):
- LLM provider settings
- Notification settings
- Cache configuration
- Feature flags
- Environment variables (masked)

**Analytics Dashboard** (`admin/analytics.html` - ~300 LOC):
- Interactive charts (Chart.js)
- Trend graphs
- Success rate breakdown
- Cost analysis charts
- Downloadable reports

**System Health** (`admin/health.html` - ~200 LOC):
- Agent status indicators
- Database connection pool
- Redis metrics
- Docker environment pool
- Resource usage graphs

**Audit Logs** (`admin/audit.html` - ~250 LOC):
- Searchable audit log
- Filter by user, action, date range
- Export to CSV
- Real-time log streaming

#### 4.3 Admin API Routes (`src/api/routes/admin.py`)
**Lines of Code**: ~600

**Endpoints**:
```
# User Management
GET    /api/v1/admin/users
POST   /api/v1/admin/users
GET    /api/v1/admin/users/{user_id}
PUT    /api/v1/admin/users/{user_id}
DELETE /api/v1/admin/users/{user_id}
POST   /api/v1/admin/users/{user_id}/reset-password
PUT    /api/v1/admin/users/{user_id}/role

# API Key Management
GET    /api/v1/admin/api-keys
POST   /api/v1/admin/api-keys
DELETE /api/v1/admin/api-keys/{key_id}
PUT    /api/v1/admin/api-keys/{key_id}/rate-limit

# System Configuration
GET    /api/v1/admin/config
PUT    /api/v1/admin/config
POST   /api/v1/admin/config/reload

# System Operations
POST   /api/v1/admin/cache/clear
GET    /api/v1/admin/environment-pool
DELETE /api/v1/admin/environment-pool/{env_id}
GET    /api/v1/admin/system/info
GET    /api/v1/admin/audit-logs

# Database
GET    /api/v1/admin/database/migrations
POST   /api/v1/admin/database/migrate
POST   /api/v1/admin/database/backup
```

---

### Step 5: Audit Logging System (~30 minutes)

#### 5.1 Audit Logger (`src/auth/audit.py`)
**Lines of Code**: ~250

**Features**:
- Automatic logging of sensitive operations
- User action tracking
- IP address and user agent logging
- Searchable audit trail

```python
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[Optional[int]]
    action: Mapped[str]  # user_login, workflow_create, config_change, etc.
    resource_type: Mapped[Optional[str]]
    resource_id: Mapped[Optional[str]]
    details: Mapped[dict]
    ip_address: Mapped[Optional[str]]
    user_agent: Mapped[Optional[str]]
    timestamp: Mapped[datetime]

async def log_audit_event(
    user_id: int,
    action: str,
    resource_type: str = None,
    resource_id: str = None,
    details: dict = None,
):
    """Log an audit event."""
```

---

### Step 6: Database Migrations (~20 minutes)

#### 6.1 New Alembic Migrations

**Users Table** (`alembic/versions/009_users.py`):
```sql
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255),
    role VARCHAR(50) NOT NULL,
    organization_id INTEGER,
    is_active BOOLEAN DEFAULT TRUE,
    is_verified BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL,
    last_login TIMESTAMP
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_organization ON users(organization_id);
```

**Organizations Table** (`alembic/versions/010_organizations.py`):
```sql
CREATE TABLE organizations (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) UNIQUE NOT NULL,
    created_at TIMESTAMP NOT NULL
);
```

**Audit Logs Table** (`alembic/versions/011_audit_logs.py`):
```sql
CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INTEGER,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(100),
    resource_id VARCHAR(255),
    details JSONB,
    ip_address VARCHAR(45),
    user_agent TEXT,
    timestamp TIMESTAMP NOT NULL
);

CREATE INDEX idx_audit_logs_user ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_audit_logs_timestamp ON audit_logs(timestamp);
```

---

## Testing Requirements

### Unit Tests
- `tests/auth/test_jwt_auth.py` (~150 LOC)
- `tests/auth/test_password.py` (~100 LOC)
- `tests/auth/test_rbac.py` (~200 LOC)
- `tests/analytics/test_analytics_engine.py` (~200 LOC)
- `tests/api/test_admin_routes.py` (~250 LOC)
- `tests/auth/test_audit.py` (~100 LOC)

**Total Test Code**: ~1,000 LOC

---

## New Dependencies

```toml
[tool.poetry.dependencies]
# Phase 9: Authentication & Authorization
pyjwt = "^2.8.0"
passlib = {extras = ["bcrypt"], version = "^1.7.4"}
bcrypt = "^4.1.0"
python-multipart = "^0.0.9"  # For form data

# Phase 9: Analytics & Visualization
pandas = "^2.2.0"  # Data analysis
numpy = "^1.26.0"  # Numerical computing
scikit-learn = "^1.4.0"  # ML for forecasting
```

---

## Success Criteria

- [ ] JWT authentication working (login, register, refresh)
- [ ] RBAC system enforcing permissions
- [ ] Admin dashboard accessible and functional
- [ ] User management (CRUD operations)
- [ ] API key management UI
- [ ] Analytics service providing insights
- [ ] Audit logging capturing all actions
- [ ] Database migrations applied
- [ ] All new features have 80%+ test coverage
- [ ] Documentation updated

---

## Phase 9 Metrics

**Expected Code Addition**:
- Production Code: ~4,000 LOC
- Test Code: ~1,000 LOC
- UI Code: ~2,000 LOC (HTML/CSS/JS)
- Configuration: ~200 LOC
- **Total**: ~7,200 LOC

**New Components**:
- 8 new Python modules (auth, RBAC, analytics)
- 7 admin UI pages
- 15+ new API endpoints
- 3 new database tables
- 3 Alembic migrations

---

## Post-Phase 9 Capabilities

After Phase 9, the system will be a complete multi-user platform with:
- ✅ Full user authentication and session management
- ✅ Granular role-based access control
- ✅ Comprehensive admin dashboard
- ✅ Advanced analytics and insights
- ✅ Complete audit trail
- ✅ Multi-tenant support (organizations)
- ✅ Self-service user management

**Total Project Statistics** (After Phase 9):
- **Total LOC**: ~36,600+
- **Phases Complete**: 10 (Phase 0-9)
- **Test Coverage**: 85%+
- **API Endpoints**: 50+
- **User Roles**: 4
- **Permissions**: 15+

---

**Phase 9 Status**: 🚀 Ready to implement
**Expected Completion**: 3-4 hours
**Value Add**: Multi-user platform + Admin dashboard + Advanced analytics
