"""Small built-in gazetteers. Fictional fixtures only rely on common given names.

These are evidence sources, not ground truth: a gazetteer hit raises a raw score and
context decides the rest. Tenants extend them via the custom recognizer registry.
"""
from __future__ import annotations

FIRST_NAMES = frozenset("""
aarav aditi aditya ajay akash amit amita ananya anil anita anjali ankit anu arjun arun aruna asha ashok
deepa deepak devi divya ganesh gita gopal hari harish indira isha jaya karthik kavya kiran krishna kumar
lakshmi lata madhu mahesh manoj meena meera mohan murali nandini naveen neha nikhil nisha padma pooja
prakash pranav priya rahul raj rajesh raju ram ramesh ravi rekha rohit sachin sandeep sanjay santosh
sarita senthil shankar shanti sheela shiva shreya sita sneha sridhar srinivas suresh swati tara uma
usha varun vijay vikram vinod vishal yash anand bala dinesh gautam ilango jayanthi kamala mani muthu
palani ramya saravanan selvi tamil thiru valli venkat
aaron adam alex alice amanda amy andrew anna anthony ben benjamin brian carlos carol charles chris
christopher daniel david diana edward elena elizabeth emily emma eric ethan grace hannah helen henry
jack jacob james jane jason jennifer jessica john jonathan joseph julia karen kate kevin laura linda
lisa maria mark mary matthew michael michelle nancy nathan nicole olivia patricia paul peter rachel
richard robert ryan sarah scott sophia steven susan thomas william zoe mohammed ahmed fatima ali omar
wei li chen yuki hiroshi kenji sofia lucas mateo
""".split())

# Native-script given names (Hindi / Tamil) for multilingual detection.
INDIC_NAMES = frozenset("""
नवीन प्रिया राहुल अमित सुनीता राजेश अंजलि विकास पूजा सुरेश अनीता रवि कविता मोहन सीता गीता अर्जुन
நவீன் ப்ரியா பிரியா அருண் கார்த்திக் லக்ஷ்மி லட்சுமி முருகன் செல்வி ரமேஷ் சுரேஷ் கவிதா மீனா ராஜா
""".split())

#: Hindi/Tamil function words that are never part of a name.
INDIC_STOPWORDS = frozenset("""
का की के में है हैं था थी थे ने को से पर और या भी तो ही यह वह इस उस एक कि जो नहीं हो गया गई किया कहा
""".split())

INDIC_HONORIFICS = ("श्री", "श्रीमती", "सुश्री", "डॉ.", "डॉ", "कुमारी", "திரு.", "திரு", "திருமதி", "செல்வி", "டாக்டர்")

TITLES = frozenset("mr mrs ms miss dr prof sir madam shri smt sri kumari mx".split())

ORG_SUFFIXES = frozenset("""
inc inc. corp corp. corporation ltd ltd. limited llc llp plc pvt gmbh co co. company technologies
technology tech systems solutions labs laboratories bank university college institute hospital
foundation group holdings partners consulting services software networks industries enterprises
""".split())

KNOWN_ORGS = frozenset("""
google microsoft amazon meta netflix infosys wipro tcs accenture ibm oracle intel nvidia
salesforce adobe cognizant hcl deloitte openai anthropic flipkart zoho swiggy zomato paytm
""".split())

#: Organisations whose names are also common nouns: need organisational context.
AMBIGUOUS_ORGS = frozenset("apple amazon oracle shell orange target subway jaguar puma".split())

LOCATIONS = frozenset("""
chennai bangalore bengaluru mumbai delhi hyderabad pune kolkata coimbatore madurai kochi jaipur
ahmedabad noida gurgaon gurugram trichy mysore india tamil-nadu karnataka kerala london paris berlin
tokyo singapore dubai sydney toronto boston seattle chicago texas california york new-york
san-francisco usa uk germany france japan china canada australia
चेन्नई मुंबई दिल्ली बेंगलुरु भारत சென்னை மதுரை கோயம்புத்தூர் இந்தியா
""".split())

MEDICAL_TERMS = frozenset("""
diabetes hypertension asthma cancer hiv aids tuberculosis depression anxiety schizophrenia epilepsy
covid-19 hepatitis arthritis migraine pregnancy dementia alzheimer's parkinson's bipolar
""".split())

#: Capitalised words that are not entities on their own.
STOPWORDS = frozenset("""
the a an this that these those i we you he she it they my our your his her its their is are was were
monday tuesday wednesday thursday friday saturday sunday january february march april may june july
august september october november december today tomorrow yesterday hello hi dear thanks regards
however therefore also and or but if when then so not no yes please note contact email phone call
ai ml api llm rag ui ux id faq ceo cto cfo vp hr it qa sql json pdf html url
engineer engineering manager developer director lead senior junior principal staff intern analyst
architect consultant scientist designer officer president head team project platform system data
forward deployed customer client user admin support sales product research company organization
department office account card number address name report summary meeting update new our
can could would should will shall may might must did does do what who whom whose where when why how which
tell show find give list get describe explain summarize summarise is are was has have had let
""".split())

#: Words after a span that suggest a person.
PERSON_AFTER = ("works", "worked", "joined", "said", "says", "is building", "is developing", "builds", "leads",
                "manages", "wrote", "was born", "lives", "is a", "is an", "is the", "has been", "reported to",
                "reports to", "told", "met", "called", "emailed", "presented", "asked", "approved", "spoke",
                "visited", "here", "'s team", "’s team", "and his", "and her", "will join",
                "ने", "का", "की", "के", "வேலை")
#: Words before a span that suggest a person.
PERSON_BEFORE_STRONG = ("my name is", "name is", "named", "i am", "i'm", "contact", "please contact", "met with",
                        "dear", "hi", "hello", "thanks", "thank you", "mr.", "ms.", "mrs.", "dr.", "reports to",
                        "managed by", "led by", "written by", "approved by", "signed by", "assigned to")
PERSON_BEFORE = ("met", "by", "manager", "colleague", "patient", "customer", "employee", "with", "cc", "from", "to",
                 "ask", "told", "and")
ORG_BEFORE_STRONG = ("works at", "work at", "working at", "worked at", "joined", "employed by", "employee of",
                     "works for", "working for", "acquired by", "subsidiary of", "ceo of", "cto of", "founder of",
                     "interned at", "role at", "position at", "job at")
ORG_BEFORE = ("at", "for", "company", "client", "vendor", "partner")
ORG_AFTER = ("released", "announced", "acquired", "reported", "launched", "shares", "stock", "inc", "corp",
             "ltd", "headquarters", "ceo", "products", "product", "'s ceo", "’s ceo", "revenue", "hired",
             "में काम", "நிறுவன")
LOC_BEFORE = ("in", "from", "near", "based in", "lives in", "located in", "moved to", "visit", "to", "city of")
NOT_ORG_CONTEXT = ("ate", "eat", "eating", "juice", "pie", "tree", "fruit", "slice", "an", "the", "green", "red",
                   "fresh", "bought", "peel", "orchard")
