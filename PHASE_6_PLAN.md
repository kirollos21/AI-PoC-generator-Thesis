# Phase 6: API & Web Interface

## Overview
Phase 6 implements a REST API and web interface for the exploit generation system. This provides programmatic access to all features and a user-friendly dashboard for visualization and monitoring.

## Core Features

### 1. REST API Server
**Location**: `src/api/server.py`

**Purpose**: FastAPI-based REST API for all system operations

**Features**:
- RESTful endpoints for all operations
- OpenAPI/Swagger documentation
- Request/response validation with Pydantic
- Error handling and logging
- CORS support
- Rate limiting

**API Structure**:
```
/api/v1/
├─ /workflows           # Workflow management
├─ /cves                # CVE operations
├─ /metrics             # Performance metrics
├─ /patterns            # Pattern library
├─ /cache               # Environment cache
├─ /health              # Health checks
└─ /ws                  # WebSocket endpoint
```

---

### 2. Workflow Endpoints
**Location**: `src/api/routes/workflows.py`

**Endpoints**:

```python
POST   /api/v1/workflows                    # Submit new workflow
POST   /api/v1/workflows/batch              # Submit batch workflows
GET    /api/v1/workflows                    # List all workflows
GET    /api/v1/workflows/{workflow_id}      # Get workflow details
GET    /api/v1/workflows/{workflow_id}/status # Get workflow status
DELETE /api/v1/workflows/{workflow_id}      # Cancel workflow
GET    /api/v1/workflows/{workflow_id}/logs # Get workflow logs
```

**Example Request**:
```json
POST /api/v1/workflows
{
  "cve_id": "CVE-2023-0001",
  "priority": "high",
  "options": {
    "max_attempts": 3,
    "timeout": 300
  }
}
```

**Example Response**:
```json
{
  "workflow_id": "wf-abc123",
  "cve_id": "CVE-2023-0001",
  "status": "queued",
  "submitted_at": "2023-10-28T12:00:00Z"
}
```

---

### 3. CVE Management Endpoints
**Location**: `src/api/routes/cves.py`

**Endpoints**:

```python
GET    /api/v1/cves                  # List CVEs
GET    /api/v1/cves/{cve_id}         # Get CVE details
POST   /api/v1/cves/scrape           # Scrape CVE data
GET    /api/v1/cves/{cve_id}/similar # Get similar CVEs
GET    /api/v1/cves/{cve_id}/exploits # Get exploits for CVE
```

---

### 4. Metrics & Monitoring Endpoints
**Location**: `src/api/routes/metrics.py`

**Endpoints**:

```python
GET /api/v1/metrics/current          # Current session metrics
GET /api/v1/metrics/daily            # Daily metrics
GET /api/v1/metrics/period           # Period metrics
GET /api/v1/metrics/workflows/{id}   # Workflow metrics
GET /api/v1/metrics/costs            # Cost breakdown
```

**Example Response**:
```json
{
  "date": "2023-10-28",
  "total_workflows": 150,
  "success_rate": 0.82,
  "avg_time": 28.5,
  "total_cost": 12.45,
  "cache_hit_rate": 0.65
}
```

---

### 5. Pattern Library Endpoints
**Location**: `src/api/routes/patterns.py`

**Endpoints**:

```python
GET    /api/v1/patterns              # List patterns
GET    /api/v1/patterns/{pattern_id} # Get pattern details
POST   /api/v1/patterns              # Create pattern
PUT    /api/v1/patterns/{pattern_id} # Update pattern
DELETE /api/v1/patterns/{pattern_id} # Delete/deprecate pattern
GET    /api/v1/patterns/stats        # Pattern statistics
GET    /api/v1/patterns/top          # Top patterns
```

---

### 6. Cache Management Endpoints
**Location**: `src/api/routes/cache.py`

**Endpoints**:

```python
GET    /api/v1/cache/stats           # Cache statistics
POST   /api/v1/cache/warmup          # Warm up cache
DELETE /api/v1/cache                 # Clear cache
GET    /api/v1/cache/environments    # List cached environments
DELETE /api/v1/cache/environments/{id} # Remove environment
```

---

### 7. WebSocket Support
**Location**: `src/api/websocket.py`

**Purpose**: Real-time updates for workflow progress

**Events**:
```python
# Client → Server
{"type": "subscribe", "workflow_id": "wf-123"}
{"type": "unsubscribe", "workflow_id": "wf-123"}

# Server → Client
{"type": "workflow_status", "workflow_id": "wf-123", "status": "running"}
{"type": "workflow_progress", "workflow_id": "wf-123", "phase": "analysis", "progress": 50}
{"type": "workflow_complete", "workflow_id": "wf-123", "result": {...}}
{"type": "metrics_update", "metrics": {...}}
```

**Example**:
```javascript
const ws = new WebSocket('ws://localhost:8000/api/v1/ws');

ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  if (data.type === 'workflow_progress') {
    console.log(`${data.phase}: ${data.progress}%`);
  }
};

ws.send(JSON.stringify({type: 'subscribe', workflow_id: 'wf-123'}));
```

---

### 8. Authentication & Authorization
**Location**: `src/api/auth.py`

**Features**:
- API key authentication
- JWT token support
- Role-based access control (RBAC)
- Rate limiting per API key

**Example**:
```python
# API Key in header
headers = {"X-API-Key": "your-api-key"}

# JWT token
headers = {"Authorization": "Bearer <jwt-token>"}
```

---

### 9. Web UI Dashboard
**Location**: `src/ui/web/`

**Technology**: HTML/CSS/JavaScript (vanilla or React)

**Pages**:

#### Dashboard (`/`)
- Active workflows count
- Success rate gauge
- Recent activity timeline
- Cost summary
- Cache statistics

#### Workflows (`/workflows`)
- Workflow list with filters
- Submit new workflow form
- Workflow details modal
- Real-time status updates

#### CVEs (`/cves`)
- CVE browser
- Search and filter
- Similar CVE visualization
- Exploit history

#### Metrics (`/metrics`)
- Interactive charts (Chart.js)
- Time-based filtering
- Cost analysis
- Performance trends

#### Patterns (`/patterns`)
- Pattern library browser
- Pattern details and usage stats
- Pattern creation form

**Mock Dashboard Layout**:
```
┌─────────────────────────────────────────────────────┐
│ POC Generator Dashboard                    [User ▼] │
├─────────────────────────────────────────────────────┤
│ [Dashboard] [Workflows] [CVEs] [Metrics] [Patterns] │
├─────────────────────────────────────────────────────┤
│                                                       │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐    │
│  │ Active     │  │ Success    │  │ Total Cost │    │
│  │ Workflows  │  │ Rate       │  │ Today      │    │
│  │    12      │  │   82%      │  │  $45.23    │    │
│  └────────────┘  └────────────┘  └────────────┘    │
│                                                       │
│  Recent Workflows                                    │
│  ┌──────────────────────────────────────────────┐  │
│  │ CVE-2023-0001  ✓ Complete    12:34 PM        │  │
│  │ CVE-2023-0002  → Running     12:35 PM        │  │
│  │ CVE-2023-0003  ⏱ Queued      12:36 PM        │  │
│  └──────────────────────────────────────────────┘  │
│                                                       │
│  Performance Chart                                   │
│  ┌──────────────────────────────────────────────┐  │
│  │  [Chart showing success rate over time]      │  │
│  └──────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────┘
```

---

## Implementation Details

### FastAPI Application Structure

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="POC Generator API",
    version="1.0.0",
    description="Automated exploit generation system",
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(workflows_router, prefix="/api/v1/workflows", tags=["workflows"])
app.include_router(cves_router, prefix="/api/v1/cves", tags=["cves"])
app.include_router(metrics_router, prefix="/api/v1/metrics", tags=["metrics"])
app.include_router(patterns_router, prefix="/api/v1/patterns", tags=["patterns"])
app.include_router(cache_router, prefix="/api/v1/cache", tags=["cache"])

# Health check
@app.get("/health")
async def health_check():
    return {"status": "healthy"}
```

### Request/Response Models

```python
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime

class WorkflowSubmitRequest(BaseModel):
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    priority: str = Field(default="normal", pattern="^(critical|high|normal|low)$")
    options: Optional[dict] = None

class WorkflowResponse(BaseModel):
    workflow_id: str
    cve_id: str
    status: str
    submitted_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Optional[dict] = None
```

### Error Handling

```python
from fastapi import HTTPException
from fastapi.responses import JSONResponse

@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "message": str(exc),
        }
    )

# Custom exceptions
class WorkflowNotFoundError(HTTPException):
    def __init__(self, workflow_id: str):
        super().__init__(
            status_code=404,
            detail=f"Workflow not found: {workflow_id}"
        )
```

---

## Integration Points

### API ↔ Orchestrator

```python
class APIServer:
    def __init__(self):
        self.orchestrator = Orchestrator()
        self.parallel_executor = ParallelExecutor(self.orchestrator)
        self.metrics_collector = MetricsCollector()

    async def submit_workflow(self, request: WorkflowSubmitRequest):
        job_id = await self.parallel_executor.submit(
            cve_id=request.cve_id,
            priority=WorkflowPriority[request.priority.upper()],
        )

        return {"workflow_id": job_id, "status": "queued"}
```

### WebSocket ↔ Workflow Updates

```python
class WorkflowEventEmitter:
    def __init__(self):
        self.connections: dict[str, list[WebSocket]] = {}

    async def emit(self, workflow_id: str, event: dict):
        if workflow_id in self.connections:
            for ws in self.connections[workflow_id]:
                await ws.send_json(event)
```

---

## Security Considerations

### API Keys
- Store hashed API keys in database
- Rate limiting per key (e.g., 100 requests/minute)
- Key expiration and rotation

### Input Validation
- Validate all inputs with Pydantic
- Sanitize CVE IDs and user inputs
- Prevent SQL injection and XSS

### HTTPS
- Use HTTPS in production
- SSL/TLS certificates
- Secure cookie flags

---

## Performance Optimization

### Caching
- Cache frequently accessed data (CVE details, patterns)
- Use Redis for API response caching
- Cache-Control headers

### Pagination
- Limit results (default 50, max 200)
- Cursor-based pagination for large datasets

### Async Operations
- All I/O operations async
- Background tasks for long-running operations

---

## Success Criteria

- ✅ REST API with all core endpoints
- ✅ WebSocket support for real-time updates
- ✅ Authentication and authorization
- ✅ OpenAPI/Swagger documentation
- ✅ Web dashboard with key visualizations
- ✅ 80%+ test coverage
- ✅ Response time < 200ms for read operations
- ✅ Proper error handling and logging

---

## Technology Stack

**Backend**:
- FastAPI 0.104+
- Uvicorn (ASGI server)
- WebSockets
- Pydantic 2.0+

**Frontend**:
- HTML5/CSS3/JavaScript
- Chart.js for visualizations
- WebSocket API for real-time updates

**Documentation**:
- OpenAPI 3.0
- Swagger UI
- ReDoc

---

## Example API Usage

### Python Client

```python
import requests

API_BASE = "http://localhost:8000/api/v1"
API_KEY = "your-api-key"

headers = {"X-API-Key": API_KEY}

# Submit workflow
response = requests.post(
    f"{API_BASE}/workflows",
    headers=headers,
    json={
        "cve_id": "CVE-2023-0001",
        "priority": "high"
    }
)

workflow = response.json()
workflow_id = workflow["workflow_id"]

# Poll for status
while True:
    response = requests.get(
        f"{API_BASE}/workflows/{workflow_id}/status",
        headers=headers
    )

    status = response.json()

    if status["status"] in ["completed", "failed"]:
        break

    time.sleep(5)

# Get results
response = requests.get(
    f"{API_BASE}/workflows/{workflow_id}",
    headers=headers
)

result = response.json()
```

### cURL Examples

```bash
# Submit workflow
curl -X POST http://localhost:8000/api/v1/workflows \
  -H "X-API-Key: your-key" \
  -H "Content-Type: application/json" \
  -d '{"cve_id": "CVE-2023-0001", "priority": "high"}'

# Get metrics
curl http://localhost:8000/api/v1/metrics/daily \
  -H "X-API-Key: your-key"

# List patterns
curl http://localhost:8000/api/v1/patterns \
  -H "X-API-Key: your-key"
```

---

## Next Steps After Phase 6

**Phase 7**: Production Hardening
- Advanced authentication (OAuth2)
- Rate limiting and quotas
- Production deployment (Docker, Kubernetes)
- Monitoring and alerting
- Backup and recovery
