# Phishing Detection System

A complete local phishing detection system with Chrome extension and Flask backend using BERT model for link analysis.

## Features

- 🔒 **Chrome Extension**: Analyzes links on any webpage
- 🤖 **AI-Powered**: Uses BERT model for accurate phishing detection
- 📊 **Dashboard**: View scan history and results
- 🔐 **Privacy-First**: All processing done locally
- 💾 **SQLite Database**: Persistent storage of scan results

## System Architecture

```
Chrome Extension → Flask Backend → BERT Model → SQLite Database
     ↓                ↓              ↓            ↓
  Extract Links   Process Data   Classify    Store Results
```

## Prerequisites

- Python 3.8+
- Chrome browser
- Internet connection (for initial model download)

## Installation & Setup

### 1. Backend Setup

1. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Start the Flask backend:**
   ```bash
   python app.py
   ```
   
   The server will start on `http://localhost:5000`
   
   **Note**: On first run, the system will download the BERT model (~500MB). This may take a few minutes.

### 2. Chrome Extension Setup

1. **Open Chrome** and go to `chrome://extensions/`

2. **Enable Developer Mode** (toggle in top-right corner)

3. **Click "Load unpacked"** and select the `extension/` folder

4. **Pin the extension** to your toolbar for easy access

## Usage

### Using the Chrome Extension

1. **Navigate to any webpage** with links

2. **Click the extension icon** in your toolbar

3. **Toggle "Enable Analysis"** to ON

4. **Click "🔒 Analyze Links"** button that appears on the page

5. **View results** in the notification popup

6. **Click "📊 Open Dashboard"** to see scan history

### Dashboard Features

- **View all scan results** with timestamps
- **Color-coded labels**: Red for phishing, Green for safe
- **Confidence scores** for each detection
- **Delete individual scans** as needed
- **Responsive design** works on all devices

## API Endpoints

### POST `/analyze`
Analyze links for phishing detection.

**Request:**
```json
{
  "links": ["https://example.com login page", "https://suspicious-site.com"]
}
```

**Response:**
```json
{
  "results": [
    {
      "content": "https://example.com login page",
      "label": "benign",
      "confidence": 0.85
    }
  ]
}
```

### GET `/dashboard`
Returns the dashboard HTML page with scan history.

### DELETE `/delete_scan/<id>`
Delete a specific scan from the database.

## Database Schema

```sql
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    content TEXT NOT NULL,
    label TEXT NOT NULL,
    confidence REAL NOT NULL
);
```

## Model Information

- **Model**: `ealvaradob/bert-finetuned-phishing`
- **Type**: BERT-based sequence classification
- **Output**: Binary classification (benign/phishing)
- **Fallback**: Rule-based classifier if model fails to load

## Privacy & Security

- ✅ **Local Processing**: All analysis done on your machine
- ✅ **No External Data**: No data sent to external servers
- ✅ **SQLite Storage**: Data stored locally in `scans.db`
- ✅ **Model Cached**: Downloaded once, used offline

## Troubleshooting

### Extension Not Working
1. Check if backend is running on `http://localhost:5000`
2. Ensure extension is enabled in Chrome
3. Check browser console for errors
4. Try refreshing the page

### Model Loading Issues
1. Check internet connection for initial download
2. Ensure sufficient disk space (~500MB for model)
3. Check Python dependencies are installed
4. Fallback classifier will work if model fails

### Database Issues
1. Check file permissions for `scans.db`
2. Ensure SQLite is available
3. Restart the Flask application

## Development

### Project Structure
```
├── app.py                 # Flask backend
├── requirements.txt       # Python dependencies
├── scans.db              # SQLite database (auto-created)
├── extension/            # Chrome extension
│   ├── manifest.json     # Extension manifest
│   ├── popup.html        # Extension popup
│   ├── popup.js          # Popup functionality
│   ├── content.js        # Content script
│   ├── background.js     # Background worker
│   └── icon*.png         # Extension icons
└── README.md             # This file
```

### Adding Features
- **New Models**: Modify `load_model()` in `app.py`
- **UI Changes**: Edit `popup.html` and `content.js`
- **Database**: Add new fields to `init_db()` function
- **API**: Add new routes in `app.py`

## Example Usage Scenarios

### Scenario 1: Email Phishing
1. Open a suspicious email in browser
2. Enable analysis in extension
3. Click "Analyze Links"
4. View results showing phishing detection

### Scenario 2: Social Media
1. Browse social media feed
2. Analyze shared links
3. Get instant feedback on link safety

### Scenario 3: Shopping Sites
1. Visit e-commerce sites
2. Analyze product links
3. Ensure safe shopping experience

## Performance Notes

- **Model Loading**: ~30 seconds on first run
- **Analysis Speed**: ~1-2 seconds per link batch
- **Memory Usage**: ~2GB RAM with model loaded
- **Storage**: ~500MB for model + database

## License

This project is for educational and research purposes. Use responsibly.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

---

**⚠️ Disclaimer**: This tool is for educational purposes. Always use multiple security measures and never rely solely on automated detection.
