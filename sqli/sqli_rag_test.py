from langchain_ollama import ChatOllama
from sqli_rag_retrieval import SQLiRAGRetriever

class SQLiRAGTester:
    """
    Simple testing pipeline for SQLi RAG system.
    """

    def __init__(self):

        # Initialize retriever
        self.retriever = SQLiRAGRetriever()

        # Initialize LLM
        self.llm = ChatOllama(
            model="deepseek-llm:7b"
        )

    # ---------------------------------------------------
    # Generate RAG Response
    # ---------------------------------------------------

    def ask(self, query: str):

        # Retrieve context
        docs = self.retriever.retrieve(query)

        context = "\n\n".join(docs)

        # Grounded Prompt
        prompt = f"""
Return ONLY the exact SQLMap command from retrieved context.

STRICT RULES:
- Use ONLY retrieved context
- Do NOT modify commands
- Do NOT invent flags
- Do NOT explain
- If answer missing return:
INSUFFICIENT_CONTEXT

Retrieved Context:
{context}

User Query:
{query}

Command:
"""

        # Generate response
        response = self.llm.invoke(prompt)

        return {
            "query": query,
            "retrieved_docs": docs,
            "response": response.content
        }

    # ---------------------------------------------------
    # Debug Full Pipeline
    # ---------------------------------------------------

    def debug(self, query: str):

        result = self.ask(query)

        print("\n================ QUERY ================\n")
        print(result["query"])

        print("\n========== RETRIEVED DOCS ============\n")

        for idx, doc in enumerate(result["retrieved_docs"], start=1):

            print(f"\n--- DOCUMENT {idx} ---\n")
            print(doc)

        print("\n============= LLM RESPONSE =============\n")
        print(result["response"])

        print("\n=======================================\n")


# ---------------------------------------------------
# Example Usage
# ---------------------------------------------------

if __name__ == "__main__":

    tester = SQLiRAGTester()

    query = "perform time based blind sql injection using sqlmap"

    tester.debug(query)