# n8n Workflow Design for ThreatScope
# Automation and Orchestration Layer

## Overview

n8n provides a visual workflow automation layer for ThreatScope, enabling:
- Scheduled enrichment jobs
- Alert generation and notifications
- Report automation
- Webhook-based integrations

## Installation

### Option 1: Docker (Recommended)
```bash
docker run -it --rm \
  --name n8n \
  -p 5678:5678 \
  -v ~/.n8n:/home/node/.n8n \
  n8nio/n8n
```

### Option 2: NPM
```bash
npm install n8n -g
n8n start
```

Access n8n at: http://localhost:5678

## Workflow 1: Automated Indicator Enrichment

### Purpose
Automatically enrich new indicators on a schedule

### Workflow Steps

1. **Trigger: Cron**
   - Schedule: `0 */6 * * *` (every 6 hours)
   - Description: "Check for new indicators"

2. **HTTP Request: Get New Indicators**
   - Method: GET
   - URL: `http://localhost:8000/api/indicators?status=new`
   - Authentication: None (for local deployment)

3. **Split In Batches**
   - Batch Size: 10
   - Description: "Process 10 indicators at a time"

4. **HTTP Request: Enrich Indicator**
   - Method: POST
   - URL: `http://localhost:8000/api/enrich`
   - Body:
     ```json
     {
       "indicator": "{{$json.indicator}}",
       "indicator_type": "{{$json.indicator_type}}"
     }
     ```

5. **If: High Risk Detected**
   - Condition: `{{$json.risk_score >= 70}}`

6. **True Branch: Send Alert**
   - Node: Email/Slack/Webhook
   - Message: "High-risk indicator detected: {{$json.indicator}}"

7. **HTTP Request: Update Status**
   - Method: PATCH
   - URL: `http://localhost:8000/api/indicators/{{$json.id}}`
   - Body: `{"status": "analyzed"}`

### n8n Workflow JSON
```json
{
  "name": "ThreatScope Auto Enrichment",
  "nodes": [
    {
      "parameters": {
        "rule": {
          "interval": [
            {
              "field": "hours",
              "hoursInterval": 6
            }
          ]
        }
      },
      "name": "Schedule Trigger",
      "type": "n8n-nodes-base.scheduleTrigger",
      "position": [250, 300]
    },
    {
      "parameters": {
        "url": "http://localhost:8000/api/indicators",
        "queryParameters": {
          "parameters": [
            {
              "name": "status",
              "value": "new"
            }
          ]
        },
        "options": {}
      },
      "name": "Get New Indicators",
      "type": "n8n-nodes-base.httpRequest",
      "position": [450, 300]
    },
    {
      "parameters": {
        "batchSize": 10,
        "options": {}
      },
      "name": "Split in Batches",
      "type": "n8n-nodes-base.splitInBatches",
      "position": [650, 300]
    },
    {
      "parameters": {
        "url": "http://localhost:8000/api/enrich",
        "method": "POST",
        "jsonParameters": true,
        "options": {},
        "bodyParametersJson": "={{ { \"indicator\": $json.indicator, \"indicator_type\": $json.indicator_type } }}"
      },
      "name": "Enrich Indicator",
      "type": "n8n-nodes-base.httpRequest",
      "position": [850, 300]
    },
    {
      "parameters": {
        "conditions": {
          "number": [
            {
              "value1": "={{$json.risk_score}}",
              "operation": "largerEqual",
              "value2": 70
            }
          ]
        }
      },
      "name": "High Risk?",
      "type": "n8n-nodes-base.if",
      "position": [1050, 300]
    }
  ],
  "connections": {
    "Schedule Trigger": {
      "main": [[{"node": "Get New Indicators"}]]
    },
    "Get New Indicators": {
      "main": [[{"node": "Split in Batches"}]]
    },
    "Split in Batches": {
      "main": [[{"node": "Enrich Indicator"}]]
    },
    "Enrich Indicator": {
      "main": [[{"node": "High Risk?"}]]
    }
  }
}
```

## Workflow 2: Alert Notification

### Purpose
Send notifications for critical alerts

### Workflow Steps

1. **Trigger: Webhook**
   - Path: `/webhook/alert`
   - Method: POST

2. **If: Critical Severity**
   - Condition: `{{$json.severity === 'critical'}}`

3. **True Branch: Immediate Notification**
   - Multiple notification channels:
     - Email
     - Slack
     - Discord
     - SMS (Twilio)

4. **False Branch: Log to File**
   - Append to alert log

### Configuration Example

**Email Node:**
```javascript
{
  "to": "security-team@example.com",
  "subject": "[CRITICAL] ThreatScope Alert: {{$json.title}}",
  "body": `
    Alert Details:
    - Indicator: {{$json.indicator}}
    - Severity: {{$json.severity}}
    - Risk Score: {{$json.risk_score}}
    - Description: {{$json.description}}
    
    Action Required: Immediate investigation
  `
}
```

**Slack Node:**
```javascript
{
  "channel": "#security-alerts",
  "text": ":rotating_light: Critical Alert",
  "attachments": [
    {
      "color": "danger",
      "title": "{{$json.title}}",
      "fields": [
        {
          "title": "Indicator",
          "value": "{{$json.indicator}}",
          "short": true
        },
        {
          "title": "Risk Score",
          "value": "{{$json.risk_score}}/100",
          "short": true
        }
      ]
    }
  ]
}
```

## Workflow 3: Daily Report Generation

### Purpose
Generate and email daily threat intelligence reports

### Workflow Steps

1. **Trigger: Cron**
   - Schedule: `0 8 * * *` (daily at 8 AM)

2. **HTTP Request: Get Statistics**
   - URL: `http://localhost:8000/api/statistics`

3. **HTTP Request: Get Critical Indicators**
   - URL: `http://localhost:8000/api/indicators?severity=critical&limit=20`

4. **Function: Format Report**
   - Generate HTML report

5. **Email: Send Report**
   - To: security team
   - Attachment: PDF report

### Function Node Code
```javascript
// Format statistics into readable report
const stats = items[0].json;

const report = `
<html>
<head>
  <style>
    body { font-family: Arial, sans-serif; }
    .metric { background: #f0f0f0; padding: 10px; margin: 10px; }
    .critical { color: #ff0000; }
  </style>
</head>
<body>
  <h1>ThreatScope Daily Report</h1>
  <p>Generated: ${new Date().toISOString()}</p>
  
  <h2>Summary</h2>
  <div class="metric">
    <strong>Total Indicators:</strong> ${stats.total_indicators}
  </div>
  <div class="metric critical">
    <strong>Critical Threats:</strong> ${stats.critical_severity}
  </div>
  <div class="metric">
    <strong>Pending Alerts:</strong> ${stats.unacknowledged_alerts}
  </div>
  
  <h2>Recommendations</h2>
  <ul>
    ${stats.critical_severity > 0 ? '<li>Investigate critical indicators immediately</li>' : ''}
    ${stats.unacknowledged_alerts > 10 ? '<li>Review and acknowledge pending alerts</li>' : ''}
  </ul>
</body>
</html>
`;

return [{ json: { report } }];
```

## Workflow 4: CSV Import Automation

### Purpose
Automatically process uploaded CSV files

### Workflow Steps

1. **Trigger: File Watcher** (or HTTP Upload)
   - Watch directory: `/data/imports/`

2. **Read File**
   - Parse CSV

3. **For Each Row**
   - Extract indicator data

4. **HTTP Request: Create Indicator**
   - POST to API

5. **Move File**
   - Move to `/data/processed/`

## Integration with ThreatScope

### API Endpoints Needed

Create a simple Flask API wrapper for n8n integration:

```python
# api.py
from flask import Flask, request, jsonify
from threatscope import ThreatScopePipeline

app = Flask(__name__)
pipeline = ThreatScopePipeline()

@app.route('/api/indicators', methods=['GET'])
def get_indicators():
    status = request.args.get('status')
    severity = request.args.get('severity')
    # Get from database based on filters
    indicators = pipeline.db.get_all_indicators()
    return jsonify(indicators)

@app.route('/api/enrich', methods=['POST'])
def enrich_indicator():
    data = request.json
    result = pipeline.process_indicator(
        data['indicator'],
        data['indicator_type']
    )
    return jsonify(result)

@app.route('/api/statistics', methods=['GET'])
def get_statistics():
    stats = pipeline.get_summary_statistics()
    return jsonify(stats)

if __name__ == '__main__':
    app.run(port=8000)
```

## Best Practices

1. **Error Handling**
   - Always include error handling nodes
   - Log failures for debugging

2. **Rate Limiting**
   - Use delay nodes between API calls
   - Respect OSINT API rate limits

3. **Monitoring**
   - Set up workflow execution logging
   - Monitor for failed executions

4. **Security**
   - Use environment variables for API keys
   - Enable n8n authentication
   - Use HTTPS in production

## Deployment Checklist

- [ ] n8n installed and running
- [ ] API endpoints accessible
- [ ] Credentials configured
- [ ] Email/Slack webhooks set up
- [ ] Workflows imported and tested
- [ ] Schedules activated
- [ ] Error notifications configured
- [ ] Backup workflows exported

## Troubleshooting

### Common Issues

1. **Workflow not triggering**
   - Check cron expression
   - Verify workflow is active

2. **API connection failed**
   - Check URL and port
   - Verify API is running

3. **Rate limit errors**
   - Increase delays between requests
   - Reduce batch sizes

## Advanced Features

### Custom JavaScript Functions
n8n allows custom JavaScript for complex logic:

```javascript
// Risk score calculation
const enrichment = $json;
const riskScore = 
  (enrichment.abuse_score * 0.4) +
  (enrichment.malicious_votes * 30) +
  (enrichment.category_score * 0.2) +
  (enrichment.recency * 0.1);

return [{ json: { ...enrichment, risk_score: riskScore } }];
```

### Conditional Workflows
Use IF nodes for different processing paths based on:
- Indicator type
- Risk score thresholds
- Data source
- Time of day

## Conclusion

n8n provides powerful automation for ThreatScope, enabling:
- Hands-free enrichment
- Real-time alerting
- Scheduled reporting
- Extensible integrations

For detailed n8n documentation: https://docs.n8n.io
