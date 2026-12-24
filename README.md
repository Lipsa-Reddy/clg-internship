# AI Agent Security Gateway
### Prompt Injection Prevention and Agent Identity Security

## 1. Project Overview

AI Agent Security Gateway is a security layer designed to protect AI agents from prompt injection attacks, malicious documents, and unauthorized agent access.

It provides a centralized gateway where agents must authenticate and obtain permission before accessing protected services.

The project combines rule-based detection, AI-based security analysis, cryptographic agent identity verification, Retrieval-Augmented Generation (RAG), and security monitoring.

## 2. Key Features

- Rule-based prompt injection detection.
- AI-based prompt injection detection using ProtectAI.
- PDF and TXT document security scanning.
- RSA-based agent identity verification.
- JWT authentication using RS256 digital signatures.
- Permission-based agent authorization.
- SQLite database for trusted agent management.
- Security audit logging.
- FastAPI backend.
- Streamlit security dashboard.
- Gemini-powered AI chat.
- Ollama-powered document embeddings.
- ChromaDB vector database.
- Retrieval-Augmented Generation (RAG).
- Knowledge-based question answering.
- Full-document summarization.
- Security validation of retrieved document context before AI processing.

## 3. System Architecture

```text
                         AI Agents
                             |
                             v
                  FastAPI Security Gateway
                             |
           +-----------------+-----------------+
           |                 |                 |
           v                 v                 v
     Authentication     Authorization      Security
                                            Detection
           |                 |                 |
           +-----------------+-----------------+
                             |
              +--------------+--------------+
              |              |              |
              v              v              v
           Prompt        Document         Audit
           Scanner       Scanner          Logger
                             |
                             v
                       SQLite Database

                    Streamlit Dashboard
                             |
                             v
                     Security Monitoring

                     AI Intelligence Layer
                             |
                +------------+------------+
                |                         |
                v                         v
             Gemini                    Ollama
          AI Generation               Embeddings
                                          |
                                          v
                                      ChromaDB
                                     Vector Store
                                          |
                                          v
                                         RAG
```

## 4. Agent Roles and Permissions

| Agent | Permissions |
|---|---|
| research_agent | scan_prompts, search_information |
| analysis_agent | scan_documents, analyze_data |
| admin_agent | scan_prompts, scan_documents, search_information, analyze_data, manage_agents |

The `admin_agent` has the combined permissions of the research and analysis agents, along with agent management access.

## 5. Technologies Used

- Python
- FastAPI
- Streamlit
- SQLite
- RSA Cryptography
- PyJWT
- Hugging Face Transformers
- ProtectAI Prompt Injection Detection Model
- PyMuPDF
- Google Gemini API
- Ollama
- nomic-embed-text
- ChromaDB
- Requests
- Python-dotenv

## 6. Project Structure

```text
AI_Agent_Security_Gateway/
|
├── config/
|
├── data/
│   ├── documents/
│   │   ├── malicious_document.txt
│   │   └── safe_document.txt
│   │
│   └── knowledge_base/
│       └── chroma/
|
├── scripts/
│   └── generate_demo_events.py
|
├── src/
│   ├── agents/
│   │   ├── ollama_client.py
│   │   └── rag_engine.py
│   │
│   ├── authentication/
│   │   ├── agent_authorization.py
│   │   ├── agent_database.py
│   │   ├── agent_identity.py
│   │   └── agent_security_manager.py
│   │
│   └── security/
│       ├── audit_logger.py
│       ├── document_scanner.py
│       ├── prompt_detector.py
│       ├── prompt_guard.py
│       └── security_engine.py
|
├── tests/
│   ├── generate_agent_keys.py
│   ├── generate_agent_token.py
│   └── test_*.py
|
├── main.py
├── dashboard.py
├── requirements.txt
├── README.md
└── .gitignore
```

Private keys, JWT tokens, environment files, databases, uploaded documents, logs, virtual environments, and model files are excluded from version control.

## 7. Installation

Navigate to the project directory:

```bash
cd ~/AI_Agent_Security_Gateway
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## 8. Administrator and API Configuration

The application requires an administrator secret for privileged agent management operations.

Set the environment variable:

```bash
export GATEWAY_ADMIN_SECRET="replace_with_a_strong_secret"
```

The administrator secret is read directly from the environment and is not automatically loaded from a `.env` file by the backend.

The Gemini AI client requires a `GEMINI_API_KEY`, configured in the project's `.env` file.

Keep both secrets private and never commit them to version control.

## 9. Agent Identity Setup

The project uses RSA key pairs for agent identity verification.

Generate an RSA key pair for the research agent:

```bash
python -m tests.generate_agent_keys
```

The generated files are:

- `data/keys/research_agent_private.pem`
- `data/keys/research_agent_public.pem`

**Important:** Running the key generator again replaces the existing research agent key pair. The new public key must be registered before the agent can authenticate.

Keep private keys confidential.

### Register the Agent

1. Start the FastAPI backend.
2. Open `http://127.0.0.1:8000/docs`.
3. Locate the `/agents/register` endpoint.
4. Submit the agent ID and corresponding RSA public key.
5. Provide the administrator secret through the `X-Admin-Secret` header.

The registered agent's public key is stored in the database.

### Generate an Authentication Token

After registering the agent, generate its authentication token:

```bash
python -m tests.generate_agent_token
```

The token is saved locally at:

```text
data/keys/research_agent_token.txt
```

The token uses RS256 digital signatures and has a limited lifetime.

Never share private keys or authentication tokens.

## 10. Running the Backend

Activate the virtual environment and configure the administrator secret.

Start FastAPI:

```bash
uvicorn main:app --reload
```

Backend:

`http://127.0.0.1:8000`

API documentation:

`http://127.0.0.1:8000/docs`

## 11. Running the Dashboard

Open another terminal:

```bash
cd ~/AI_Agent_Security_Gateway
source .venv/bin/activate
```

Start Streamlit:

```bash
streamlit run dashboard.py
```

Dashboard:

`http://localhost:8501`

The dashboard provides the following workspaces:

- Overview
- AI Chat
- Document Scanner
- Security Analytics
- Agent Management
- Audit Logs

## 12. AI Chat and Document Embedding Setup

The project uses two different AI components for generation and document embeddings.

### Gemini AI Generation

Google Gemini is used for:

- AI Chat responses.
- Document summarization.
- Generating AI-powered answers using retrieved knowledge.

The configured generation model is:

`gemini-3.5-flash-lite`

A valid `GEMINI_API_KEY` is required.

### Ollama Document Embeddings

Ollama is used to generate document embeddings for the RAG knowledge base.

Install Ollama separately using its official installation instructions.

Download the embedding model:

```bash
ollama pull nomic-embed-text
```

Start the Ollama server:

```bash
ollama serve
```

The embedding service uses:

`http://127.0.0.1:11434`

The configured embedding model is:

`nomic-embed-text`

Ollama is used for embeddings, not for the current Gemini-powered AI response generation.

## 13. Retrieval-Augmented Generation and Full-Document Summarization

### Retrieval-Augmented Generation (RAG)

The project implements a RAG pipeline that allows AI agents to retrieve relevant information from indexed documents.

The workflow includes:

1. Extracting text from documents.
2. Splitting document content into smaller chunks.
3. Generating vector embeddings using Ollama and `nomic-embed-text`.
4. Storing embeddings in ChromaDB.
5. Retrieving relevant document chunks based on user queries.
6. Applying security checks to retrieved content.
7. Passing approved context to the Gemini generation layer.

The current RAG configuration uses:

- Vector database: ChromaDB
- Collection: `project_knowledge`
- Distance metric: Cosine similarity
- Chunk size: 1000 characters
- Chunk overlap: 150 characters
- Retrieval limit: 4 chunks
- Retrieval distance threshold: 0.65

### Full-Document Summarization

The project supports summarization of complete documents stored in the knowledge base.

Unlike ordinary retrieval, this workflow processes all indexed chunks belonging to the selected document.

The summarization workflow:

1. Retrieves all indexed chunks for the selected document.
2. Scans every chunk using the security detection engine.
3. Blocks summarization if malicious content is detected.
4. Processes safe chunks in batches of four.
5. Generates partial summaries.
6. Combines partial summaries into a final summary.
7. Records the summarization operation in the security audit log.

Malicious document content is blocked before it reaches the AI summarization stage.

## 14. Testing

Run the complete automated test suite:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

The authenticated API integration tests require the backend to be running and a valid, unexpired agent token.

The current project test suite contains 66 passing tests.

### Test Coverage

Install Coverage.py if necessary:

```bash
pip install coverage
```

Run coverage:

```bash
coverage run --source=src -m unittest discover -s tests -p "test_*.py"
```

View the coverage report:

```bash
coverage report -m
```

Coverage reports measure executed statements. Review the actual coverage report for current results.

Coverage does not guarantee that every possible behavior or security vulnerability has been tested.

## 15. Security Considerations and Limitations

- Private keys and JWT tokens must never be shared.
- Administrator secrets and API keys must remain outside version control.
- Prompt scan audit events store prompt length and SHA-256 hashes instead of raw prompts.
- Document scanning currently supports PDF and TXT files.
- Image-only PDF pages and hidden document metadata or objects are not fully covered.
- Prompt detection combines rule-based checks with an AI detection model.
- Ollama must be running for document embedding operations.
- Gemini API access requires a valid API key and is subject to provider usage limits and pricing.
- The gateway is a prototype and requires further security testing before production deployment.

## 16. Future Improvements

- Real-time integration with external AI agents.
- Improved detection of image-based and hidden document threats.
- Advanced agent management.
- Docker deployment.
- Expanded security testing.
- Additional monitoring and reporting capabilities.

## 17. Project Status

The current prototype includes:

- Agent authentication and identity verification.
- Permission-based authorization.
- Rule-based and AI-based prompt injection detection.
- PDF and TXT document scanning.
- Retrieval-Augmented Generation using ChromaDB.
- Ollama-powered document embeddings.
- Gemini-powered AI Chat.
- Full-document summarization with security checks.
- Security audit logging.
- FastAPI backend.
- Streamlit security dashboard.

The complete automated test suite currently passes all 66 tests.