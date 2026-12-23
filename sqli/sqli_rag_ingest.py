import json
import os
import sys
from pathlib import Path
from langchain_core.documents import Document
from langchain_milvus import Milvus

from pymilvus import connections, utility

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from llm import get_embeddings  # noqa: E402

connections.connect(
    alias="default",
    host="localhost",
    port="19530"
)

collection_name = "sqli_docs"

if utility.has_collection(collection_name):
    utility.drop_collection(collection_name)
    print(f"Dropped existing collection: {collection_name}")

DATA_DIR = "sqli/sqli_docs"

docs = []

for file in os.listdir(DATA_DIR):

    if file.endswith(".json"):

        with open(os.path.join(DATA_DIR, file), "r", encoding="utf-8") as f:

            data = json.load(f)

            for item in data:

                text = f"""
                Tool: {item.get('tool', '')}
                Category: {item.get('category', '')}
                Description: {item.get('description', '')}
                Command: {item.get('command', '')}
                Intent: {", ".join(item.get('intent', []))}
                Technique: {item.get('technique', '')}
                DBMS: {", ".join(item.get('dbms', []))}
                Risk Level: {item.get('risk_level', '')}
                Payload: {item.get('payload', '')}
                """

                docs.append(
                    Document(
                        page_content=text.strip(),
                        metadata={
                            "source": file,
                            "tool": item.get("tool", ""),
                            "category": item.get("category", ""),
                            "technique": item.get("technique", "")
                        }
                    )
                )

print(f"Loaded {len(docs)} documents")

# Create embeddings — config.py's EMBEDDING_PROVIDER switch (llm.py's
# get_embeddings()), not a hardcoded Ollama model. Must match whatever
# the retriever (sqli_rag_retrieval.py) uses to query this collection —
# embedding spaces aren't interchangeable between providers/models.
embeddings = get_embeddings()

# Store into Milvus
vectorstore = Milvus.from_documents(
    documents=docs,
    embedding=embeddings,
    collection_name="sqli_docs"
)

print("SQLi documents indexed successfully.")