# import json
# import re
# import os

# from datasets import Dataset

# from ragas import evaluate
# from ragas.metrics import (
#     faithfulness
# )
# from ragas.run_config import RunConfig

# from ragas.embeddings import LangchainEmbeddingsWrapper
# from ragas.llms import LangchainLLMWrapper

# from langchain_ollama import (
#     ChatOllama,
#     OllamaEmbeddings
# )

# from sqli_rag_retrieval import SQLiRAGRetriever


# # ---------------------------------------------------
# # Load Dataset
# # ---------------------------------------------------

# BASE_DIR = os.path.dirname(
#     os.path.abspath(__file__)
# )

# dataset_path = os.path.join(
#     BASE_DIR,
#     "sqli_ragas_dataset.json"
# )

# with open(dataset_path, "r") as f:
#     eval_data = json.load(f)


# # ---------------------------------------------------
# # Initialize Retriever + LLM
# # ---------------------------------------------------

# retriever = SQLiRAGRetriever(
#     top_k=1
# )

# ollama_llm = ChatOllama(
#     model="deepseek-llm:7b",
#     temperature=0,
#     num_predict=64
# )

# ragas_llm = LangchainLLMWrapper(
#     ollama_llm
# )

# ollama_embeddings = OllamaEmbeddings(
#     model="nomic-embed-text"
# )

# ragas_embeddings = LangchainEmbeddingsWrapper(
#     ollama_embeddings
# )


# # ---------------------------------------------------
# # Build Evaluation Samples
# # ---------------------------------------------------

# questions = []
# answers = []
# contexts = []
# ground_truths = []

# for item in eval_data:

#     question = item["question"]

#     ground_truth = json.dumps(
#         item["ground_truth"],
#         separators=(",", ":")
#     )

#     # ---------------------------------------------------
#     # Retrieve Docs
#     # ---------------------------------------------------

#     retrieved_docs = retriever.retrieve(question)

#     # Keep ONLY command lines
#     filtered_context = []

#     for doc in retrieved_docs:

#         lines = doc.split("\n")

#         for line in lines:

#             if "Command:" in line:

#                 filtered_context.append(
#                     line.replace(
#                         "Command:",
#                         ""
#                     ).strip()
#                 )

#     context = "\n".join(filtered_context)

#     # ---------------------------------------------------
#     # Prompt
#     # ---------------------------------------------------

#     prompt = f"""
# Return ONLY compact valid JSON.

# STRICT RULES:
# - Use ONLY retrieved command
# - Do NOT modify command
# - Do NOT explain
# - Do NOT add markdown
# - Output EXACTLY one JSON object
# - Output must EXACTLY match retrieved command
# - Copy command character-for-character
# - Do NOT add any tokens
# - Do NOT remove any tokens

# OUTPUT FORMAT:
# {{"command":"<exact command>"}}

# Exact Command To Copy:
# {context}

# User Query:
# {question}

# JSON:
# """

#     # ---------------------------------------------------
#     # Generate Response
#     # ---------------------------------------------------

#     response = ollama_llm.invoke(prompt)

#     response_text = response.content.strip()

#     # ---------------------------------------------------
#     # Extract JSON Safely
#     # ---------------------------------------------------

#     match = re.search(
#         r'\{.*?\}',
#         response_text,
#         re.DOTALL
#     )

#     if match:

#         try:

#             parsed_answer = json.loads(
#                 match.group()
#             )

#             answer = json.dumps(
#                 parsed_answer,
#                 separators=(",", ":")
#             )

#         except Exception:

#             answer = '{"command":"INVALID_JSON"}'

#     else:

#         answer = '{"command":"INVALID_JSON"}'

#     # ---------------------------------------------------
#     # Debug Prints
#     # ---------------------------------------------------

#     print("\n========== GENERATED ANSWER ==========\n")
#     print(answer)

#     print("\n========== GROUND TRUTH ==========\n")
#     print(ground_truth)

#     # ---------------------------------------------------
#     # Store Samples
#     # ---------------------------------------------------

#     questions.append(question)

#     answers.append(answer)

#     contexts.append(retrieved_docs)

#     ground_truths.append(ground_truth)


# # ---------------------------------------------------
# # Debug Dataset Sizes
# # ---------------------------------------------------

# print("\n========== DATASET COUNTS ==========\n")

# print("Questions:", len(questions))
# print("Answers:", len(answers))
# print("Contexts:", len(contexts))
# print("Ground Truths:", len(ground_truths))


# # ---------------------------------------------------
# # Create Dataset
# # ---------------------------------------------------

# dataset = Dataset.from_dict({
#     "question": questions,
#     "answer": answers,
#     "contexts": contexts,
#     "ground_truth": ground_truths
# })


# # ---------------------------------------------------
# # Run RAGAS
# # ---------------------------------------------------

# result = evaluate(
#     dataset=dataset,
#     metrics=[
#         faithfulness
#     ],
#     llm=ragas_llm,
#     embeddings=ragas_embeddings,
#     run_config=RunConfig(timeout=900)
# )


# # ---------------------------------------------------
# # Final Results
# # ---------------------------------------------------

# print("\n========== RAGAS RESULTS ==========\n")

# print(result)

# print("\n===================================\n")


import json
import os

from datasets import Dataset

from ragas import evaluate
from ragas.metrics import (
    faithfulness
)
from ragas.run_config import RunConfig

from ragas.embeddings import LangchainEmbeddingsWrapper
from ragas.llms import LangchainLLMWrapper

from langchain_ollama import (
    ChatOllama,
    OllamaEmbeddings
)

from sqli_rag_retrieval import SQLiRAGRetriever


# ---------------------------------------------------
# Load Dataset
# ---------------------------------------------------

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

dataset_path = os.path.join(
    BASE_DIR,
    "sqli_ragas_dataset.json"
)

with open(dataset_path, "r") as f:
    eval_data = json.load(f)


# ---------------------------------------------------
# Initialize Retriever
# ---------------------------------------------------

retriever = SQLiRAGRetriever(
    top_k=1
)


# ---------------------------------------------------
# RAGAS LLM + Embeddings
# (Used ONLY by RAGAS internally)
# ---------------------------------------------------

ragas_eval_llm = ChatOllama(
    model="deepseek-llm:7b",
    temperature=0
)

ragas_llm = LangchainLLMWrapper(
    ragas_eval_llm
)

ollama_embeddings = OllamaEmbeddings(
    model="nomic-embed-text"
)

ragas_embeddings = LangchainEmbeddingsWrapper(
    ollama_embeddings
)


# ---------------------------------------------------
# Build Evaluation Samples
# ---------------------------------------------------

questions = []
answers = []
contexts = []
ground_truths = []

for item in eval_data:

    question = item["question"]

    ground_truth = json.dumps(
        item["ground_truth"],
        separators=(",", ":")
    )

    # ---------------------------------------------------
    # Retrieve Docs
    # ---------------------------------------------------

    retrieved_docs = retriever.retrieve(question)

    # ---------------------------------------------------
    # Extract ONLY Commands
    # ---------------------------------------------------

    filtered_context = []

    for doc in retrieved_docs:

        lines = doc.split("\n")

        for line in lines:

            if "Command:" in line:

                command = (
                    line.replace("Command:", "")
                    .strip()
                )

                filtered_context.append(command)

    # ---------------------------------------------------
    # Retrieval-Only Architecture
    # NO GENERATION
    # ---------------------------------------------------

    if len(filtered_context) > 0:

        selected_command = filtered_context[0]

    else:

        selected_command = "NO_COMMAND_FOUND"

    answer = json.dumps(
        {
            "command": selected_command
        },
        separators=(",", ":")
    )

    # ---------------------------------------------------
    # Debug Prints
    # ---------------------------------------------------

    print("\n========== GENERATED ANSWER ==========\n")
    print(answer)

    print("\n========== GROUND TRUTH ==========\n")
    print(ground_truth)

    # ---------------------------------------------------
    # Store Samples
    # ---------------------------------------------------

    questions.append(question)

    answers.append(answer)

    contexts.append(filtered_context)

    ground_truths.append(ground_truth)


# ---------------------------------------------------
# Debug Dataset Sizes
# ---------------------------------------------------

print("\n========== DATASET COUNTS ==========\n")

print("Questions:", len(questions))
print("Answers:", len(answers))
print("Contexts:", len(contexts))
print("Ground Truths:", len(ground_truths))


# ---------------------------------------------------
# Create Dataset
# ---------------------------------------------------

dataset = Dataset.from_dict({
    "question": questions,
    "answer": answers,
    "contexts": contexts,
    "ground_truth": ground_truths
})


# ---------------------------------------------------
# Run RAGAS
# ---------------------------------------------------

result = evaluate(
    dataset=dataset,
    metrics=[
        faithfulness
    ],
    llm=ragas_llm,
    embeddings=ragas_embeddings,
    run_config=RunConfig(
        timeout=300
    )
)


# ---------------------------------------------------
# Final Results
# ---------------------------------------------------

print("\n========== RAGAS RESULTS ==========\n")

print(result)

print("\n===================================\n")