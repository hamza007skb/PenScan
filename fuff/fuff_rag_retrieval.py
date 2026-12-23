import sys
from pathlib import Path

from langchain_milvus import Milvus
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from llm import get_embeddings  # noqa: E402


class FFUFRAGRetriever:
    """
    Handles FFUF VectorDB retrieval for RAG pipeline.
    """

    def __init__(
        self,
        # Was "cybersec_rag" — didn't match fuff_rag_ingest.py's own
        # "ffuf_docs", so this retriever queried an empty/wrong collection
        # even with Ollama+Milvus both healthy. Confirmed this session.
        collection_name: str = "ffuf_docs",
        host: str = "localhost",
        port: str = "19530",
        top_k: int = 5,
    ):

        # Embedding model — config.py's EMBEDDING_PROVIDER switch, not a
        # hardcoded Ollama model (see llm.py's get_embeddings()).
        self.embeddings = get_embeddings()

        # Connect to Milvus
        self.vectorstore = Milvus(
            embedding_function=self.embeddings,
            collection_name=collection_name,
            connection_args={
                "host": host,
                "port": port,
            },
        )

        self.top_k = top_k

    # ---------------------------------------------------
    # Retrieve Relevant Documents
    # ---------------------------------------------------

    def retrieve(
        self,
        query: str,
        category: Optional[str] = None
    ) -> List[str]:

        # langchain_milvus.Milvus (unlike the old, sunset
        # langchain_community.vectorstores.Milvus) filters via a Milvus
        # boolean expression string (`expr`), not a `filter` dict — passing
        # `filter` collided with the library's own internal keyword and
        # raised "got multiple values for keyword argument 'filter'".
        expr = 'tool == "ffuf"'
        if category:
            expr += f' and category == "{category}"'
        search_kwargs = {"k": self.top_k, "expr": expr}

        retriever = self.vectorstore.as_retriever(
            search_kwargs=search_kwargs
        )

        docs = retriever.invoke(query)

        return [doc.page_content for doc in docs]

    # ---------------------------------------------------
    # Retrieve + Merge Context
    # ---------------------------------------------------

    def get_context(
        self,
        query: str,
        category: Optional[str] = None
    ) -> str:

        docs = self.retrieve(
            query=query,
            category=category
        )

        return "\n\n".join(docs)

    # ---------------------------------------------------
    # Debug Retrieval
    # ---------------------------------------------------

    def debug_retrieve(
        self,
        query: str,
        category: Optional[str] = None
    ):

        expr = 'tool == "ffuf"'
        if category:
            expr += f' and category == "{category}"'
        search_kwargs = {"k": self.top_k, "expr": expr}

        retriever = self.vectorstore.as_retriever(
            search_kwargs=search_kwargs
        )

        docs = retriever.invoke(query)

        print("\n========== RETRIEVED DOCS ==========\n")

        for idx, doc in enumerate(docs, start=1):

            print(f"\n--- DOCUMENT {idx} ---")
            print(doc.page_content)

            if hasattr(doc, "metadata"):

                print("\nMetadata:")
                print(doc.metadata)

        print("\n====================================\n")


# ---------------------------------------------------
# Example Usage
# ---------------------------------------------------

if __name__ == "__main__":

    retriever = FFUFRAGRetriever()

    # Example 1
    query = "ffuf match only 200 responses"

    print("\nQUERY:", query)

    context = retriever.get_context(
        query=query,
        category="matchers"
    )

    print("\n========== FINAL CONTEXT ==========\n")
    print(context)

    # Example 2
    retriever.debug_retrieve(
        query="recursive directory fuzzing",
        category="recursion"
    )