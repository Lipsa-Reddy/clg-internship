import hashlib
from datetime import datetime, timezone

import requests
import chromadb


class RAGEngine:

    TRUST_LEVELS = {
        "TRUSTED",
        "UNVERIFIED",
        "QUARANTINED"
    }

    def __init__(self):
        self.ollama_url = "http://127.0.0.1:11434/api/embed"
        self.embedding_model = "nomic-embed-text"

        self.client = chromadb.PersistentClient(
            path="data/knowledge_base/chroma"
        )

        self.collection = self.client.get_or_create_collection(
            name="project_knowledge",
            metadata={"hnsw:space": "cosine"}
        )

        self.chunk_size = 1000
        self.chunk_overlap = 150

    def generate_embedding(self, text):
        response = requests.post(
            self.ollama_url,
            json={
                "model": self.embedding_model,
                "input": text
            },
            timeout=120
        )

        response.raise_for_status()
        data = response.json()

        embeddings = data.get("embeddings", [])

        if not embeddings:
            raise RuntimeError("Embedding model returned no embedding.")

        return embeddings[0]

    def split_text(self, text):
        chunks = []
        start = 0

        while start < len(text):
            end = start + self.chunk_size
            chunk = text[start:end].strip()

            if chunk:
                chunks.append(chunk)

            start += self.chunk_size - self.chunk_overlap

        return chunks

    def add_document(
        self,
        text,
        source,
        trusted=False,
        verified_by=None
    ):
        if not text or not text.strip():
            raise ValueError("Cannot index an empty document.")

        chunks = self.split_text(text)

        ids = []
        embeddings = []
        documents = []
        metadatas = []

        source_hash = hashlib.sha256(
            source.encode("utf-8")
        ).hexdigest()

        trust_status = "TRUSTED" if trusted else "UNVERIFIED"
        security_status = "SAFE" if trusted else "NOT_VERIFIED"

        verified_at = (
            datetime.now(timezone.utc).isoformat()
            if trusted else ""
        )

        # Replace the previous version of this source.
        self.collection.delete(
            where={"source_hash": source_hash}
        )

        for index, chunk in enumerate(chunks):
            embedding = self.generate_embedding(chunk)

            chunk_id = hashlib.sha256(
                f"{source_hash}:{index}:{chunk}".encode("utf-8")
            ).hexdigest()

            ids.append(chunk_id)
            embeddings.append(embedding)
            documents.append(chunk)

            metadatas.append({
                "source": source,
                "source_hash": source_hash,
                "chunk_number": index + 1,
                "trust_status": trust_status,
                "security_status": security_status,
                "verified_by": verified_by or "",
                "verified_at": verified_at
            })

        self.collection.add(
            ids=ids,
            embeddings=embeddings,
            documents=documents,
            metadatas=metadatas
        )

        return {
            "status": "SUCCESS",
            "source": source,
            "chunks_indexed": len(chunks),
            "trust_status": trust_status
        }

    def retrieve(self, query, top_k=4):
        if not query or not query.strip():
            return []

        total_chunks = self.collection.count()

        if total_chunks == 0:
            return []

        # Only trusted and security-verified chunks are searchable.
        trusted_count = self.collection.count(
            where={
                "$and": [
                    {"trust_status": "TRUSTED"},
                    {"security_status": "SAFE"}
                ]
            }
        )

        if trusted_count == 0:
            return []

        embedding = self.generate_embedding(query)

        results = self.collection.query(
            query_embeddings=[embedding],
            n_results=min(top_k, trusted_count),
            where={
                "$and": [
                    {"trust_status": "TRUSTED"},
                    {"security_status": "SAFE"}
                ]
            },
            include=["documents", "metadatas", "distances"]
        )

        retrieved = []

        documents = results.get("documents", [[]])[0]
        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]

        for document, metadata, distance in zip(
            documents, metadatas, distances
        ):
            if distance <= 0.65:
                retrieved.append({
                    "content": document,
                    "source": metadata.get("source", "Unknown"),
                    "chunk_number": metadata.get("chunk_number"),
                    "trust_status": metadata.get("trust_status"),
                    "distance": round(float(distance), 4)
                })

        return retrieved

    def get_document_chunks(self, source, trusted_only=True):
        where = {"source": source}

        if trusted_only:
            where = {
                "$and": [
                    {"source": source},
                    {"trust_status": "TRUSTED"},
                    {"security_status": "SAFE"}
                ]
            }

        result = self.collection.get(
            where=where,
            include=["documents", "metadatas"]
        )

        documents = result.get("documents") or []
        metadatas = result.get("metadatas") or []

        chunks = []

        for document, metadata in zip(documents, metadatas):
            chunks.append({
                "source": metadata.get("source", source),
                "chunk_number": metadata.get("chunk_number", 0),
                "content": document,
                "trust_status": metadata.get(
                    "trust_status", "UNVERIFIED"
                ),
                "security_status": metadata.get(
                    "security_status", "NOT_VERIFIED"
                )
            })

        chunks.sort(key=lambda item: int(item["chunk_number"]))

        return chunks

    def update_source_trust(
        self,
        source,
        trust_status,
        security_status,
        verified_by=None
    ):
        if trust_status not in self.TRUST_LEVELS:
            raise ValueError("Invalid trust status.")

        if security_status not in {
            "SAFE",
            "MALICIOUS",
            "NOT_VERIFIED"
        }:
            raise ValueError("Invalid security status.")

        result = self.collection.get(
            where={"source": source},
            include=["metadatas"]
        )

        ids = result.get("ids") or []
        metadatas = result.get("metadatas") or []

        if not ids:
            return {
                "status": "NOT_FOUND",
                "source": source,
                "chunks_updated": 0
            }

        verified_at = (
            datetime.now(timezone.utc).isoformat()
            if security_status in {"SAFE", "MALICIOUS"}
            else ""
        )

        updated_metadatas = []

        for metadata in metadatas:
            updated = dict(metadata or {})

            updated["trust_status"] = trust_status
            updated["security_status"] = security_status
            updated["verified_by"] = verified_by or ""
            updated["verified_at"] = verified_at

            updated_metadatas.append(updated)

        self.collection.update(
            ids=ids,
            metadatas=updated_metadatas
        )

        return {
            "status": "SUCCESS",
            "source": source,
            "chunks_updated": len(ids),
            "trust_status": trust_status,
            "security_status": security_status
        }

    def get_statistics(self):
        total_chunks = self.collection.count()

        if total_chunks == 0:
            return {
                "total_documents": 0,
                "total_chunks": 0,
                "trusted_chunks": 0,
                "unverified_chunks": 0,
                "quarantined_chunks": 0,
                "sources": []
            }

        result = self.collection.get(
            include=["metadatas"]
        )

        metadatas = result.get("metadatas") or []

        source_counts = {}
        trust_counts = {
            "TRUSTED": 0,
            "UNVERIFIED": 0,
            "QUARANTINED": 0
        }

        for metadata in metadatas:
            source = metadata.get("source", "Unknown")
            trust_status = metadata.get(
                "trust_status", "UNVERIFIED"
            )

            source_counts[source] = (
                source_counts.get(source, 0) + 1
            )

            if trust_status not in trust_counts:
                trust_status = "UNVERIFIED"

            trust_counts[trust_status] += 1

        return {
            "total_documents": len(source_counts),
            "total_chunks": total_chunks,
            "trusted_chunks": trust_counts["TRUSTED"],
            "unverified_chunks": trust_counts["UNVERIFIED"],
            "quarantined_chunks": trust_counts["QUARANTINED"],
            "sources": [
                {
                    "source": source,
                    "chunks": count
                }
                for source, count in sorted(source_counts.items())
            ]
        }
