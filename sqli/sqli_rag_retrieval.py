from langchain_community.vectorstores import Milvus
from langchain_ollama import OllamaEmbeddings
from typing import List


class SQLiRAGRetriever:
    """
    Handles SQLi VectorDB retrieval for RAG pipeline.
    """

    def __init__(
        self,
        collection_name: str = "sqli_docs",
        host: str = "localhost",
        port: str = "19530",
        embedding_model: str = "nomic-embed-text",
        top_k: int = 1,
    ):

        self.embeddings = OllamaEmbeddings(
            model=embedding_model
        )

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