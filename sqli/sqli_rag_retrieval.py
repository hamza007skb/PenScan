import sys
from pathlib import Path

from langchain_milvus import Milvus
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from llm import get_embeddings  # noqa: E402


class SQLiRAGRetriever:
    """
    Handles SQLi VectorDB retrieval for RAG pipeline.
    """

    def __init__(
        self,
        collection_name: str = "sqli_docs",
        host: str = "localhost",
        port: str = "19530",
        top_k: int = 1,
    ):

        # Embedding model — config.py's EMBEDDING_PROVIDER switch, not a
        # hardcoded Ollama model (see llm.py's get_embeddings()).
        self.embeddings = get_embeddings()

        self.vectorstore = Milvus(
            embedding_function=self.embeddings,
            collection_name=collection_name,
            connection_args={
                "host": host,
                "port": port,
            },
        )

        self.retriever = self.vectorstore.as_retriever(
            search_kwargs={"k": top_k}
        )

    # ---------------------------------------------------
    # Retrieve Relevant Documents
    # ---------------------------------------------------

    def retrieve(self, query: str) -> List[str]:

        docs = self.retriever.invoke(query)

        return [doc.page_content for doc in docs]

    # ---------------------------------------------------
    # Retrieve + Merge Context
    # ---------------------------------------------------

    def get_context(self, query: str) -> str:

        docs = self.retrieve(query)

        return "\n\n".join(docs)

    # ---------------------------------------------------
    # Debug Retrieval
    # ---------------------------------------------------

    def debug_retrieve(self, query: str):

        docs = self.retriever.invoke(query)

        print("\n========== RETRIEVED DOCS ==========\n")

        for idx, doc in enumerate(docs, start=1):

            print(f"\n--- DOCUMENT {idx} ---")
            print(doc.page_content)

            if hasattr(doc, "metadata"):
                print("\nMetadata:", doc.metadata)

        print("\n====================================\n")


# ---------------------------------------------------
# Example Usage
# ---------------------------------------------------

if __name__ == "__main__":

    retriever = SQLiRAGRetriever()

    query = "time based blind sql injection using sqlmap"

    print("\nQUERY:", query)

    context = retriever.get_context(query)

    print("\n========== FINAL CONTEXT ==========\n")
    print(context)