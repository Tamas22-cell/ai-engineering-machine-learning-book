from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

def retrieve(query,docs):
    x=TfidfVectorizer().fit_transform([query,*docs])
    return docs[cosine_similarity(x[:1],x[1:]).argmax()]
