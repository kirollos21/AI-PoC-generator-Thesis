# Phase 4: Environment Builder

## Overview
Phase 4 implements sophisticated Docker orchestration for creating complex vulnerable environments. This goes beyond Phase 3's simple single-container validation to support multi-container scenarios, custom networks, persistent volumes, and realistic attack surfaces.

## Architecture

### Core Components

#### 1. Environment Builder
**Location**: `src/agents/environment_builder/builder.py`

**Purpose**: Orchestrate creation of complex vulnerable environments

**Features**:
- Template-based environment creation
- Docker Compose integration
- Multi-container coordination
- Network configuration
- Volume management
- Health checking
- Automatic cleanup

#### 2. Environment Templates
**Location**: `src/agents/environment_builder/templates/`

**Purpose**: Pre-configured environments for different vulnerability types

**Templates**:
- **SQLi Environment**:
  - Web app (Flask/PHP)
  - MySQL database
  - Vulnerable login/search forms

- **XSS Environment**:
  - Web server (Nginx/Apache)
  - Comment/feedback forms
  - Stored and reflected XSS scenarios

- **RCE Environment**:
  - Application server
  - File upload functionality
  - Command injection points

- **SSRF Environment**:
  - Web proxy
  - Internal services
  - URL fetching functionality

- **Deserialization Environment**:
  - Python/Java application
  - Pickle/Java serialization
  - Untrusted data handling

#### 3. Docker Compose Manager
**Location**: `src/agents/environment_builder/compose_manager.py`

**Purpose**: Manage Docker Compose configurations programmatically

**Features**:
- Dynamic compose file generation
- Service orchestration
- Dependency management
- Port mapping
- Environment variables

#### 4. Network Manager
**Location**: `src/agents/environment_builder/network_manager.py`

**Purpose**: Configure Docker networks for isolation and routing

**Features**:
- Custom network creation
- Subnet configuration
- Network isolation
- Inter-container communication
- DNS configuration

#### 5. Volume Manager
**Location**: `src/agents/environment_builder/volume_manager.py`

**Purpose**: Manage persistent data and state

**Features**:
- Volume creation and mounting
- Database initialization scripts
- Configuration file injection
- Log persistence
- Cleanup management

---

## Environment Template Structure

### Template Definition
```python
@dataclass
class EnvironmentTemplate:
    """Environment template definition."""

    name: str
    vulnerability_types: list[str]
    containers: list[ContainerConfig]
    networks: list[NetworkConfig]
    volumes: list[VolumeConfig]
    environment_vars: dict[str, str]
    healthchecks: list[HealthCheck]
    setup_scripts: list[str]
    cleanup_scripts: list[str]

    metadata: dict[str, Any] = field(default_factory=dict)
```

### Container Configuration
```python
@dataclass
class ContainerConfig:
    """Container configuration."""

    name: str
    image: str
    ports: list[PortMapping]
    environment: dict[str, str]
    volumes: list[VolumeMount]
    networks: list[str]
    depends_on: list[str]
    healthcheck: Optional[HealthCheck]
    command: Optional[str]
```

---

## Example: SQL Injection Environment

### Docker Compose Configuration
```yaml
version: '3.8'

services:
  webapp:
    image: vulnerableapp:sqli
    ports:
      - "8080:80"
    environment:
      - DB_HOST=mysql
      - DB_USER=webapp
      - DB_PASS=insecure123
    depends_on:
      mysql:
        condition: service_healthy
    networks:
      - vuln_net

  mysql:
    image: mysql:8.0
    environment:
      - MYSQL_ROOT_PASSWORD=rootpass
      - MYSQL_DATABASE=webapp
      - MYSQL_USER=webapp
      - MYSQL_PASSWORD=insecure123
    volumes:
      - ./init.sql:/docker-entrypoint-initdb.d/init.sql
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost"]
      interval: 5s
      timeout: 5s
      retries: 5
    networks:
      - vuln_net

networks:
  vuln_net:
    driver: bridge
    ipam:
      config:
        - subnet: 172.20.0.0/16
```

### Web Application Code (Flask)
```python
# vulnerableapp/app.py
from flask import Flask, request, render_template
import mysql.connector

app = Flask(__name__)

def get_db():
    return mysql.connector.connect(
        host="mysql",
        user="webapp",
        password="insecure123",
        database="webapp"
    )

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # VULNERABLE: Direct SQL injection
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(query)
        user = cursor.fetchone()

        if user:
            return "Login successful!"
        return "Login failed!"

    return render_template('login.html')
```

---

## Multi-Container Scenarios

### Scenario 1: SSRF with Internal Services
```
┌─────────────┐
│  Web App    │ (public, port 8080)
│  (Flask)    │
└──────┬──────┘
       │ SSRF
       ↓
┌─────────────┐
│  Internal   │ (private, no external access)
│  API Server │
└─────────────┘
```

### Scenario 2: File Upload RCE
```
┌─────────────┐
│  Web Server │ (Nginx, port 80)
│             │
└──────┬──────┘
       │
       ↓
┌─────────────┐
│  App Server │ (PHP-FPM, internal)
│             │
└──────┬──────┘
       │
       ↓
┌─────────────┐
│  File Store │ (Volume mount)
│             │
└─────────────┘
```

---

## Environment Lifecycle

### 1. Creation Phase
```python
builder = EnvironmentBuilder()

# Select template
template = builder.get_template("sqli")

# Create environment
env = await builder.create_environment(
    template=template,
    cve_id="CVE-2023-0001",
    custom_config={
        "db_password": "custom_pass",
        "port": 8080
    }
)

# Wait for ready
await env.wait_until_ready(timeout=60)
```

### 2. Usage Phase
```python
# Get connection info
connection_info = env.get_connection_info()
# {"webapp_url": "http://172.20.0.2:8080", ...}

# Execute exploit
exploit_result = await validator.validate_exploit(
    exploit_code=exploit,
    environment=env
)
```

### 3. Cleanup Phase
```python
# Collect logs
logs = await env.collect_logs()

# Stop and remove
await env.cleanup()
```

---

## Health Checking

### Health Check Types

1. **HTTP Health Checks**
```python
HealthCheck(
    type="http",
    endpoint="http://localhost:8080/health",
    expected_status=200,
    timeout=5,
    interval=2,
    retries=30
)
```

2. **TCP Port Checks**
```python
HealthCheck(
    type="tcp",
    host="mysql",
    port=3306,
    timeout=5
)
```

3. **Command Execution**
```python
HealthCheck(
    type="exec",
    command=["mysqladmin", "ping", "-h", "localhost"],
    expected_output="mysqld is alive",
    timeout=5
)
```

4. **Container Status**
```python
HealthCheck(
    type="container",
    container_name="webapp",
    expected_status="running"
)
```

---

## Network Isolation Strategies

### Strategy 1: Complete Isolation
```python
NetworkConfig(
    name="vuln_isolated",
    driver="bridge",
    internal=True,  # No external access
    ipam={
        "subnet": "172.25.0.0/16",
        "gateway": "172.25.0.1"
    }
)
```

### Strategy 2: Controlled Access
```python
NetworkConfig(
    name="vuln_controlled",
    driver="bridge",
    internal=False,
    ipam={"subnet": "172.26.0.0/16"},
    ingress_rules=[
        {"port": 8080, "protocol": "tcp", "source": "host"}
    ],
    egress_rules=[
        {"deny": "0.0.0.0/0"}  # Block all outbound
    ]
)
```

### Strategy 3: Multi-Network
```python
# Public network (webapp)
public_net = NetworkConfig(name="public", ...)

# Private network (database)
private_net = NetworkConfig(name="private", internal=True, ...)

# Webapp connected to both
webapp.networks = ["public", "private"]
# Database only on private
database.networks = ["private"]
```

---

## Volume Management

### Volume Types

1. **Database Initialization**
```python
VolumeConfig(
    name="mysql_init",
    type="bind",
    source="./init_scripts",
    target="/docker-entrypoint-initdb.d",
    read_only=True
)
```

2. **Application Code**
```python
VolumeConfig(
    name="webapp_code",
    type="bind",
    source="./vulnerable_app",
    target="/var/www/html",
    read_only=True
)
```

3. **Persistent Data**
```python
VolumeConfig(
    name="mysql_data",
    type="volume",
    target="/var/lib/mysql"
)
```

4. **Configuration Files**
```python
VolumeConfig(
    name="nginx_config",
    type="bind",
    source="./nginx.conf",
    target="/etc/nginx/nginx.conf",
    read_only=True
)
```

---

## Environment Agent Integration

### Updated Validator Agent
```python
class ValidatorAgent(BaseAgent):
    """Enhanced with environment builder support."""

    def __init__(self):
        super().__init__(agent_id="validator-1")
        self.env_builder = EnvironmentBuilder()

    async def validate_exploit(
        self,
        exploit: dict,
        cve_id: str,
        vuln_type: str
    ):
        # Create appropriate environment
        template = self.env_builder.get_template_for_type(vuln_type)
        env = await self.env_builder.create_environment(
            template=template,
            cve_id=cve_id
        )

        try:
            # Wait for environment ready
            await env.wait_until_ready(timeout=60)

            # Execute exploit
            result = await self._execute_in_environment(
                exploit=exploit,
                environment=env
            )

            return result
        finally:
            # Always cleanup
            await env.cleanup()
```

---

## Implementation Plan

### Week 1: Core Infrastructure
- [x] Phase 3 Complete
- [ ] Environment Builder base class
- [ ] Template system architecture
- [ ] Docker Compose manager

### Week 2: Templates & Configuration
- [ ] SQL Injection template
- [ ] XSS template
- [ ] RCE template
- [ ] Network manager
- [ ] Volume manager

### Week 3: Integration & Testing
- [ ] Health checking system
- [ ] Validator agent integration
- [ ] Unit tests
- [ ] Integration tests

### Week 4: Advanced Features
- [ ] Custom template creation
- [ ] Environment debugging tools
- [ ] Performance optimization
- [ ] Documentation

---

## Success Criteria

- ✅ Create complex multi-container environments
- ✅ Template library for common vulnerability types
- ✅ Network isolation and configuration
- ✅ Volume management for persistent data
- ✅ Comprehensive health checking
- ✅ Integration with Validator agent
- ✅ Automatic cleanup and resource management
- ✅ 80%+ test coverage

---

## Security Considerations

### Container Security
- Run as non-root users where possible
- Read-only root filesystems
- No privileged containers
- Capability dropping
- Resource limits (CPU, memory, PIDs)

### Network Security
- Default deny all egress
- Minimal port exposure
- Internal networks for sensitive services
- No host network mode

### Data Security
- Temporary volumes cleaned after use
- No sensitive data in images
- Environment variable protection
- Secrets management

---

## Next Steps After Phase 4

**Phase 5**: Advanced Features
- Learning from validation results
- Environment caching and reuse
- Parallel environment creation
- Custom environment builder DSL

**Phase 6**: API & Web Interface
- REST API for all operations
- Web UI for visualization
- Real-time monitoring
- Interactive exploit testing

**Phase 7**: Production Hardening
- Authentication and authorization
- Rate limiting
- Resource quotas
- Audit logging enhancements
- Production deployment guides
