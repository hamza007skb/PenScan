import json
import os
import sys
from pathlib import Path
from langchain_core.documents import Document
from langchain_milvus import Milvus

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from llm import get_embeddings  # noqa: E402

DATA_DIR = "nmap/nmap_docs"

docs = []

for file in os.listdir(DATA_DIR):

    if file.endswith(".json"):

        with open(os.path.join(DATA_DIR, file), "r") as f:

            data = json.load(f)

            for item in data:

                text = f"""
                Tool: Nmap

                Flag: {item.get('flag', '')}

                Name:
                {item.get('name', '')}

                Purpose:
                {item.get('purpose', '')}

                Use Case:
                {item.get('use_case', '')}
                """

                docs.append(
                    Document(
                        page_content=text,
                        metadata={
                            "tool": "nmap",
                            "flag": item.get("flag"),
                            "name": item.get("name"),
                            "source": file
                        }
                    )
                )

# Embedding model — config.py's EMBEDDING_PROVIDER switch (llm.py's
# get_embeddings()), not a hardcoded Ollama model. Must match whatever
# the retriever (nmap_rag_retrieval.py) uses to query this collection —
# embedding spaces aren't interchangeable between providers/models.
embeddings = get_embeddings()

# Store vectors
vectorstore = Milvus.from_documents(
    docs,
    embeddings,
    collection_name="nmap_docs"
)

print("Nmap documents indexed successfully.")