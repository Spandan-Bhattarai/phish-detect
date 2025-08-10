from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import sqlite3
import json
from datetime import datetime
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import os

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Global variables for model
model = None
tokenizer = None

def load_model():
    """Load the phishing detection model"""
    global model, tokenizer
    try:
        print("Loading model...")
        model_name = "ealvaradob/bert-finetuned-phishing"
        tokenizer = AutoTokenizer.from_pretrained(model_name)
        model = AutoModelForSequenceClassification.from_pretrained(model_name)
        model.eval()
        print("Model loaded successfully!")
    except Exception as e:
        print(f"Error loading model: {e}")
        # Fallback to a simple rule-based classifier
        model = None
        tokenizer = None

def init_db():
    """Initialize SQLite database"""
    conn = sqlite3.connect('scans.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            content TEXT NOT NULL,
            label TEXT NOT NULL,
            confidence REAL NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def insert_scan(content, label, confidence):
    """Insert a scan result into the database"""
    conn = sqlite3.connect('scans.db')
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO scans (timestamp, content, label, confidence) VALUES (?, ?, ?, ?)',
        (datetime.now().isoformat(), content, label, confidence)
    )
    conn.commit()
    conn.close()

def get_all_scans():
    """Retrieve all scan results from the database"""
    conn = sqlite3.connect('scans.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scans ORDER BY timestamp DESC')
    scans = cursor.fetchall()
    conn.close()
    return scans

def clear_all_scans():
    """Clear all scan results from the database"""
    conn = sqlite3.connect('scans.db')
    cursor = conn.cursor()
    cursor.execute('DELETE FROM scans')
    conn.commit()
    conn.close()

def classify_text(text):
    """Classify text as phishing or benign"""
    
    # Pre-filtering for obviously legitimate content
    text_lower = text.lower().strip()
    
    # Whitelist for obviously legitimate domains and patterns
    legitimate_patterns = [
        # 'mail to:',  # Email links are generally safe
        #'medium.com',  # Known legitimate site
        'github.com',  # Known legitimate site
        'stackoverflow.com',  # Known legitimate site
        '127.0.0.1',  # Local development
        # 'localhost',    Local development
        'policy.',     # Policy pages are usually safe
        'blog.',       # Blog pages are usually safe
        'terms',       # Terms of service pages
        'privacy',     # Privacy policy pages
        'rules',       # Rules pages
        'speechify.com',
        'google.com'
    ]
    
    # Check if content matches any legitimate pattern
    for pattern in legitimate_patterns:
        if pattern in text_lower:
            return "benign", 0.95  # High confidence for legitimate content
    
    if model is None or tokenizer is None:
        # Fallback rule-based classifier
        suspicious_keywords = ['login', 'signin', 'test_iPhone', 'alert', 'banking', 'password', 'verify', 'account', 'secure', 'bank', 'paypal', 'urgent', 'suspended', 'verify now']
        text_lower = text.lower()
        suspicious_count = sum(1 for keyword in suspicious_keywords if keyword in text_lower)
        
        if suspicious_count >= 2:
            return "phishing", 0.75
        else:
            return "benign", 0.65
    
    try:
        # Tokenize and predict
        inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
        
        with torch.no_grad():
            outputs = model(**inputs)
            probabilities = torch.softmax(outputs.logits, dim=1)
            
        # Assuming model outputs: [benign, phishing]
        benign_prob = probabilities[0][0].item()
        phishing_prob = probabilities[0][1].item()
        
        # Apply additional logic to reduce false positives
        if phishing_prob > benign_prob:
            # Double-check with whitelist patterns
            if any(pattern in text_lower for pattern in legitimate_patterns):
                return "benign", max(benign_prob, 0.8)
            return "phishing", phishing_prob
        else:
            return "benign", benign_prob
            
    except Exception as e:
        print(f"Error in classification: {e}")
        return "benign", 0.5

@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze links/texts for phishing"""
    try:
        data = request.get_json()
        if not data or 'links' not in data:
            return jsonify({'error': 'No links provided'}), 400
        
        links = data['links']
        results = []
        
        for link in links:
            label, confidence = classify_text(link)
            insert_scan(link, label, confidence)
            results.append({
                'content': link,
                'label': label,
                'confidence': confidence
            })
        
        return jsonify({'results': results})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/dashboard')
def dashboard():
    """Dashboard page showing scan history"""
    scans = get_all_scans()
    
    # Calculate statistics
    total_scans = len(scans)
    phishing_count = len([s for s in scans if s[3] == 'phishing'])
    benign_count = len([s for s in scans if s[3] == 'benign'])
    avg_confidence = sum(s[4] for s in scans) / total_scans if total_scans > 0 else 0
    
    html_template = '''
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Phishing Detection Dashboard</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
        <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <style>
            body { background-color: #f8f9fa; }
            .navbar-brand { font-weight: bold; }
            .stats-card { 
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                border-radius: 15px;
                padding: 20px;
                margin-bottom: 20px;
                box-shadow: 0 4px 15px rgba(0,0,0,0.1);
            }
            .stats-card.phishing { 
                background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%);
            }
            .stats-card.benign { 
                background: linear-gradient(135deg, #2ed573 0%, #1e90ff 100%);
            }
            .stats-card.confidence { 
                background: linear-gradient(135deg, #ffa726 0%, #ff7043 100%);
            }
            .stats-number { font-size: 2.5rem; font-weight: bold; }
            .stats-label { font-size: 0.9rem; opacity: 0.9; }
            .filter-section { 
                background: white; 
                border-radius: 10px; 
                padding: 20px; 
                margin-bottom: 20px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            }
            .table-container { 
                background: white; 
                border-radius: 10px; 
                padding: 20px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            }
            .table { margin-bottom: 0; }
            .table thead th { 
                background-color: #343a40; 
                color: white; 
                border: none;
                font-weight: 600;
            }
            .phishing { color: #dc3545; font-weight: bold; }
            .benign { color: #198754; font-weight: bold; }
            .confidence-bar {
                background-color: #e9ecef;
                border-radius: 10px;
                height: 8px;
                overflow: hidden;
            }
            .confidence-fill {
                height: 100%;
                border-radius: 10px;
                transition: width 0.3s ease;
            }
            .confidence-fill.phishing { background: linear-gradient(90deg, #ff6b6b, #ee5a24); }
            .confidence-fill.benign { background: linear-gradient(90deg, #2ed573, #1e90ff); }
            .btn-filter { margin-right: 10px; margin-bottom: 10px; }
            .chart-container { 
                background: white; 
                border-radius: 10px; 
                padding: 20px;
                margin-bottom: 20px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            }
            .timestamp { font-size: 0.85rem; color: #6c757d; }
            .content-cell { max-width: 300px; word-wrap: break-word; }
            .badge { font-size: 0.8rem; }
        </style>
    </head>
    <body>
        <!-- Navigation -->
        <nav class="navbar navbar-dark bg-dark">
            <div class="container">
                <span class="navbar-brand">
                    <i class="fas fa-shield-alt me-2"></i>
                    Phishing Detection Dashboard
                </span>
                <span class="navbar-text">
                    <i class="fas fa-clock me-1"></i>
                    Last updated: <span id="lastUpdate"></span>
                </span>
            </div>
        </nav>

        <div class="container mt-4">
            <!-- Statistics Cards -->
            <div class="row">
                <div class="col-md-3">
                    <div class="stats-card">
                        <div class="stats-number">{{ total_scans }}</div>
                        <div class="stats-label">Total Scans</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="stats-card phishing">
                        <div class="stats-number">{{ phishing_count }}</div>
                        <div class="stats-label">Phishing Detected</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="stats-card benign">
                        <div class="stats-number">{{ benign_count }}</div>
                        <div class="stats-label">Safe Links</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="stats-card confidence">
                        <div class="stats-number">{{ "%.1f"|format(avg_confidence * 100) }}%</div>
                        <div class="stats-label">Avg Confidence</div>
                    </div>
                </div>
            </div>

            <!-- Charts -->
            <div class="row">
                <div class="col-md-6">
                    <div class="chart-container">
                        <h5><i class="fas fa-chart-pie me-2"></i>Detection Distribution</h5>
                        <canvas id="pieChart" width="400" height="200"></canvas>
                    </div>
                </div>
                <div class="col-md-6">
                    <div class="chart-container">
                        <h5><i class="fas fa-chart-line me-2"></i>Confidence Distribution</h5>
                        <canvas id="confidenceChart" width="400" height="200"></canvas>
                    </div>
                </div>
            </div>

            <!-- Filters and Actions -->
            <div class="filter-section">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <h5 class="mb-0"><i class="fas fa-filter me-2"></i>Filters</h5>
                    <button class="btn btn-danger" onclick="clearHistory()" {% if total_scans == 0 %}disabled{% endif %}>
                        <i class="fas fa-trash-alt me-1"></i>Clear All History
                    </button>
                </div>
                <button class="btn btn-outline-primary btn-filter" onclick="filterScans('all')">
                    <i class="fas fa-list me-1"></i>All ({{ total_scans }})
                </button>
                <button class="btn btn-outline-danger btn-filter" onclick="filterScans('phishing')">
                    <i class="fas fa-exclamation-triangle me-1"></i>Phishing ({{ phishing_count }})
                </button>
                <button class="btn btn-outline-success btn-filter" onclick="filterScans('benign')">
                    <i class="fas fa-check-circle me-1"></i>Safe ({{ benign_count }})
                </button>
                <button class="btn btn-outline-warning btn-filter" onclick="filterScans('high-confidence')">
                    <i class="fas fa-star me-1"></i>High Confidence
                </button>
                <div class="mt-3">
                    <input type="text" id="searchInput" class="form-control" placeholder="Search in content..." onkeyup="filterBySearch()">
                </div>
            </div>

            <!-- Results Table -->
            <div class="table-container">
                <h5><i class="fas fa-table me-2"></i>Scan Results</h5>
                <div class="table-responsive">
                    <table class="table table-hover" id="scansTable">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Content</th>
                                <th>Label</th>
                                <th>Confidence</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for scan in scans %}
                            <tr class="scan-row" data-label="{{ scan[3] }}" data-confidence="{{ scan[4] }}" data-content="{{ scan[2].lower() }}">
                                <td class="timestamp">{{ scan[1] }}</td>
                                <td class="content-cell">{{ scan[2] }}</td>
                                <td>
                                    <span class="badge bg-{{ 'danger' if scan[3] == 'phishing' else 'success' }}">
                                        {{ scan[3].upper() }}
                                    </span>
                                </td>
                                <td>
                                    <div class="d-flex align-items-center">
                                        <div class="confidence-bar me-2" style="width: 60px;">
                                            <div class="confidence-fill {{ scan[3] }}" style="width: {{ scan[4] * 100 }}%"></div>
                                        </div>
                                        <span class="small">{{ "%.1f"|format(scan[4] * 100) }}%</span>
                                    </div>
                                </td>
                                <td>
                                    <button class="btn btn-danger btn-sm" onclick="deleteScan({{ scan[0] }})">
                                        <i class="fas fa-trash"></i>
                                    </button>
                                </td>
                            </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
                
                {% if not scans %}
                <div class="alert alert-info text-center">
                    <i class="fas fa-info-circle me-2"></i>
                    No scans found. Use the Chrome extension to analyze links!
                </div>
                {% endif %}
            </div>
        </div>
        
        <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
        <script>
            // Update last update time
            document.getElementById('lastUpdate').textContent = new Date().toLocaleString();
            
            // Pie Chart
            const pieCtx = document.getElementById('pieChart').getContext('2d');
            new Chart(pieCtx, {
                type: 'doughnut',
                data: {
                    labels: ['Safe Links', 'Phishing Detected'],
                    datasets: [{
                        data: [{{ benign_count }}, {{ phishing_count }}],
                        backgroundColor: ['#2ed573', '#ff6b6b'],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            position: 'bottom'
                        }
                    }
                }
            });
            
            // Confidence Chart
            const confidenceCtx = document.getElementById('confidenceChart').getContext('2d');
            const confidenceData = [{% for scan in scans %}{{ scan[4] * 100 }}{% if not loop.last %}, {% endif %}{% endfor %}];
            {% if scans %}
            new Chart(confidenceCtx, {
                type: 'bar',
                data: {
                    labels: confidenceData.map((_, i) => `Scan ${i + 1}`),
                    datasets: [{
                        label: 'Confidence %',
                        data: confidenceData,
                        backgroundColor: confidenceData.map(c => c > 80 ? '#2ed573' : c > 60 ? '#ffa726' : '#ff6b6b'),
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    scales: {
                        y: {
                            beginAtZero: true,
                            max: 100
                        }
                    }
                }
            });
            {% endif %}
            
            // Filter functions
            function filterScans(type) {
                const rows = document.querySelectorAll('.scan-row');
                rows.forEach(row => {
                    const label = row.dataset.label;
                    const confidence = parseFloat(row.dataset.confidence);
                    let show = false;
                    
                    switch(type) {
                        case 'all':
                            show = true;
                            break;
                        case 'phishing':
                            show = label === 'phishing';
                            break;
                        case 'benign':
                            show = label === 'benign';
                            break;
                        case 'high-confidence':
                            show = confidence > 0.8;
                            break;
                    }
                    
                    row.style.display = show ? '' : 'none';
                });
                
                // Update active filter button
                document.querySelectorAll('.btn-filter').forEach(btn => btn.classList.remove('btn-primary'));
                event.target.classList.add('btn-primary');
            }
            
            function filterBySearch() {
                const searchTerm = document.getElementById('searchInput').value.toLowerCase();
                const rows = document.querySelectorAll('.scan-row');
                
                rows.forEach(row => {
                    const content = row.dataset.content;
                    row.style.display = content.includes(searchTerm) ? '' : 'none';
                });
            }
            
            function deleteScan(id) {
                if (confirm('Are you sure you want to delete this scan?')) {
                    fetch('/delete_scan/' + id, { method: 'DELETE' })
                        .then(response => response.json())
                        .then(data => {
                            if (data.success) {
                                location.reload();
                            } else {
                                alert('Error deleting scan');
                            }
                        });
                }
            }
            
            function clearHistory() {
                if (confirm('Are you sure you want to clear ALL scan history? This action cannot be undone.')) {
                    fetch('/clear_history', { method: 'POST' })
                        .then(response => response.json())
                        .then(data => {
                            if (data.success) {
                                alert('All scan history cleared successfully!');
                                location.reload();
                            } else {
                                alert('Error clearing history: ' + data.error);
                            }
                        })
                        .catch(error => {
                            alert('Error clearing history: ' + error);
                        });
                }
            }
        </script>
    </body>
    </html>
    '''
    
    return render_template_string(html_template, scans=scans, total_scans=total_scans, phishing_count=phishing_count, benign_count=benign_count, avg_confidence=avg_confidence)

@app.route('/clear_history', methods=['POST'])
def clear_history():
    """Clear all scan history from the database"""
    try:
        clear_all_scans()
        return jsonify({'success': True, 'message': 'All scan history cleared successfully'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/delete_scan/<int:scan_id>', methods=['DELETE'])
def delete_scan(scan_id):
    """Delete a scan from the database"""
    try:
        conn = sqlite3.connect('scans.db')
        cursor = conn.cursor()
        cursor.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
        conn.commit()
        conn.close()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/')
def home():
    """Home page"""
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Phishing Detection System</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    </head>
    <body>
        <div class="container mt-5">
            <h1>Phishing Detection System</h1>
            <p>Backend is running successfully!</p>
            <a href="/dashboard" class="btn btn-primary">Open Dashboard</a>
        </div>
    </body>
    </html>
    '''

if __name__ == '__main__':
    print("Initializing phishing detection system...")
    init_db()
    load_model()
    print("Starting Flask server on http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
