"""Private reference algorithm; no session, IO, or authorization."""
def merge(spans):
    out=[]
    for a,b in sorted((a,b) for a,b in spans):
        if out and a<=out[-1][1]:out[-1]=(out[-1][0],max(b,out[-1][1]))
        else:out.append((a,b))
    return out
def difference(query,history):
    q,h=merge(query),merge(history);out=[];j=0
    for a,b in q:
        while j<len(h) and h[j][1]<=a:j+=1
        cursor=a;k=j
        while k<len(h) and h[k][0]<b:
            c,d=h[k]
            if c>cursor:out.append((cursor,min(c,b)))
            cursor=max(cursor,d)
            if cursor>=b:break
            k+=1
        if cursor<b:out.append((cursor,b))
        j=k
    return out
