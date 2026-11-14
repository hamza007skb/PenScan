import json
import os
from langchain_core.documents import Document
from langchain_community.vectorstores import Milvus
from langchain_ollama import OllamaEmbeddings

# Path containing all ffuf JSON files
DATA_DIR = "fuff/fuff_docs"

docs = []

# Loop through every JSON file
for file in os.listdir(DATA_DIR):

    if file.endswith(".json"):

        file_path = os.path.join(DATA_DIR, file)

        with open(file_path, "r", encoding="utf-8") as f:

            data = json.load(f)

            # Category name from filename
            category = file.replace(".json", "")

            for item in data:

                # Create semantic text for embedding
                text = f"""
                Tool: ffuf

                Category:
                {category}

                Flag:
                {item.get('flag', '')}

                Name:
                {item.get('name', '')}

                Purpose:
                {item.get('purpose', '')}

                Use Case:
                {item.get('use_case', '')}

                Example:
                {item.get('example', '')}
                """

                # Create LangChain document
                docs.append(
                    Document(
                        page_content=text,
                        metadata={
                            "tool": "ffuf",
                            "category": category,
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

# Store embeddings in Milvus
vectorstore = Milvus.from_documents(
    docs,
    embeddings,
    collection_name="ffuf_docs"
)

print("FFUF documents indexed successfully.")