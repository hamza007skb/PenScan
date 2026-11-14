from langchain_community.vectorstores import Milvus
from langchain_ollama import OllamaEmbeddings
from typing import List, Optional


class FFUFRAGRetriever:
    """
    Handles FFUF VectorDB retrieval for RAG pipeline.
    """

    def __init__(
        self,
        collection_name: str = "cybersec_rag",
        host: str = "localhost",
        port: str = "19530",
        embedding_model: str = "nomic-embed-text",
        top_k: int = 5,
    ):

        # Embedding model
        self.embeddings = OllamaEmbeddings(
            model=embedding_model
        )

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

        search_kwargs = {
            "k": self.top_k,
            "filter": {
                "tool": "ffuf"
            }
        }

        # Optional category filtering
        if category:

            search_kwargs["filter"]["category"] = category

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

        search_kwargs = {
            "k": self.top_k,
            "filter": {
                "tool": "ffuf"
            }
        }

        if category:

            search_kwargs["filter"]["category"] = category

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