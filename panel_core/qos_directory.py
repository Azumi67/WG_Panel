"""Bounded QoS directory parameters and aggregate policy queries."""
from sqlalchemy import String, cast, literal, or_
from panel_core.inventory_paging import PageRequest, page_query


def directory_options(args, kind):
    def number(key, default, maximum):
        raw = str(args.get(kind+'_'+key, default))
        return int(raw) if raw.isascii() and raw.isdecimal() and len(raw)<=7 and 1<=int(raw)<=maximum else default
    size = number('size', 10, 50)
    if size not in (10,25,50):size=10
    query = str(args.get(kind+'_q', '')).strip()[:128].replace('\x00','')
    cap = args.get(kind+'_cap','all')
    if cap not in ('all','limited','uncapped'):cap='all'
    return PageRequest(number('page',1,1000000),size,query),cap


def policy_page(query, id_column, label, policy, kind, options, cap):
    query=query.outerjoin(policy,policy.scope==literal(kind+'-')+cast(id_column,String))
    limited=or_(policy.down>0,policy.up>0)
    if cap=='limited':query=query.filter(limited)
    elif cap=='uncapped':query=query.filter(or_(policy.scope.is_(None),~limited))
    return page_query(query,options,columns=(label,),order=(label,id_column))


def directory_links(kind, options, cap, meta, preserved):
    params={**preserved,'tab':'qos',kind+'_q':options.search,kind+'_cap':cap,kind+'_size':options.size}
    page=meta['page']; pages=meta['total_pages']
    return dict(**meta,search=options.search,cap=cap,kind=kind,
                start=(page-1)*options.size+1 if meta['total'] and page<=pages else 0,
                end=min(page*options.size,meta['total']) if page<=pages else 0,
                preserved=preserved,previous={**params,kind+'_page':min(page-1,max(1,pages))} if page>1 else None,
                next={**params,kind+'_page':page+1} if page<pages else None)
