import json
import os
from langchain_core.documents import Document
from langchain_community.vectorstores import Milvus
from langchain_ollama import OllamaEmbeddings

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

# Embedding model
embeddings = OllamaEmbeddings(
    model="nomic-embed-text"
)

# Store vectors
vectorstore = Milvus.from_documents(
    docs,
    embeddings,
    collection_name="nmap_docs"
)

print("Nmap documents indexed successfully.")