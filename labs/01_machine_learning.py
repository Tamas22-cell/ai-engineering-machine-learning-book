from sklearn.datasets import load_iris
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression

def run():
    X,y=load_iris(return_X_y=True)
    a,b,c,d=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
    return LogisticRegression(max_iter=500).fit(a,c).score(b,d)

if __name__=='__main__': print(run())
