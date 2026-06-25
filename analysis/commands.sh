#Commands used to investigate firewall.log

##Repeated Connection Attempts

awk '{ 
src=""                     
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){          
split($i,a,"=")            
src=a[2]}                  
if($i ~ /^DPT=/){
split($i,b,"=")            
dpt=b[2]}}
if(src!="" && dpt != "")
print src,dpt
}' logs/firewall.log | sort | uniq -c | sort -nr   


awk '{
src=""
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]}}
if(src!="" && dpt!="")
print src,dpt
}' logs/firewall.log | sort | uniq -c | sort -nr | awk '{print $2}' | head -2 > analysis/outputs/RConnAttempts.txt


while read -r ip;do
echo "[RepeatedConnAttempts] $ip"
grep "$ip" logs/firewall.log | awk '{
timestamp=""
action=""
dpt=""
timestamp=$1" "$2" "$3   
for(i=1;i<=NF;i++){
if($i ~ /^\[UFW/){ 
gsub(/\]/,"",$(i+1))
action=$(i+1)}     
if($i ~ /^DPT=/){
split($i,a,"=")  
dpt=a[2]}}     
if(action != "" && dpt!="")
print timestamp,action,dpt
}'
done < analysis/outputs/RConnAttempts.txt



##Port Scanning

awk '{
src=""
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){  
split($i,b,"=")
dpt=b[2]}}
combo[src,dpt]=1}
END {
for(x in combo){
split(x,a,SUBSEP)
src=a[1]
count[src]++}
for(src in count)
print count[src],src
}' logs/firewall.log | sort -nr


awk '{
src=""                     
dpt=""
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")            
src=a[2]}                  
if($i ~ /^DPT=/){
split($i,b,"=")            
dpt=b[2]}
}
if(src!="" && dpt !="")
combo[src,dpt]=1}    
END{
for(x in combo){
split(x,a,SUBSEP)          
src=a[1]                   
count[src]++}        
for(src in count)
print count[src],src
}' logs/firewall.log | sort -nr | awk '{print $2}' | head -3 > analysis/outputs/PortScan.txt



 while read -r ip;do
echo "[PortScanning] $ip"
grep "$ip" logs/firewall.log | awk '{       
timestamp=""
action=""                  
dpt=""
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i ~ /^\[UFW/){
gsub(/\]/,"",$(i+1))       
action=$(i+1)}
if($i ~ /^DPT=/){
split($i,a,"=")            
dpt=a[2]}
}
if(action!="" && dpt!="")
print timestamp,action,dpt
}'
done < analysis/outputs/PortScan.txt



##Allowed traffic

grep "ALLOW" logs/firewall.log | awk '{
timestamp=""
src=""
dpt=""
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]}
if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]}}
if(src!="" && dpt!="")
print timestamp,src,dpt
}' 



--------------------------------------------------------------------------------------------------------------

#Commands used to investigate ssh.log

##Brute Force

grep "Failed password" logs/ssh.log | awk '{
src=""                     
user=""
for(i=1;i<=NF;i++){
if($i == "from"){
src=$(i+1)}                
if($i=="for"){
user=$(i+1)}}
if(src!="" && user!="")
print src,user
}' | sort | uniq -c | sort -nr


grep "Failed password" logs/ssh.log | awk '{
src=""                     
user=""
for(i=1;i<=NF;i++){
if($i == "from"){
src=$(i+1)}                
if($i=="for"){
user=$(i+1)}}
if(src!="" && user!="")
print src,user
}' | sort | uniq -c | sort -nr | awk '{print $2}' | head -1 > analysis/outputs/bruteForce.txt


while read -r ip;do
echo "[Brute Force] $ip"
grep "$ip" logs/ssh.log | awk '{            
timestamp=""
action=""
user=""
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i == "password"){
action = $(i-1)}
if($i == "for"){
user=$(i+1)}}
if(action !="" && user != "")
print timestamp,action,user
}'
done < analysis/outputs/bruteForce.txt


##Password Spraying

grep "Failed password" logs/ssh.log | awk '{
src=""                     
user=""
for(i=1;i<=NF;i++){
if($i == "from"){
src=$(i+1)}                
if($i == "for"){
user=$(i+1)}}
if(src!="" && user!=""){
combo[src,user]=1}}  
END{
for(x in combo){
split(x,a,SUBSEP)          
src=a[1]                   
count[src]++}        
for(src in count){
print count[src],src}
}' | sort -nr


grep "Failed password" logs/ssh.log | awk '{
src=""
user=""
for(i=1;i<=NF;i++){
if($i == "from"){
src=$(i+1)}
if($i == "for"){
user=$(i+1)}}
if(src!="" && user!=""){
combo[src,user]=1}}
END{
for(x in combo){
split(x,a,SUBSEP)
src=a[1]
count[src]++}
for(src in count){
print count[src],src}
}' | sort -nr | awk '{print $2}' | head -1 > analysis/outputs/pwdSpraying.txt


while read -r ip;do
echo "[PasswordSpraying] $ip"
grep "$ip" logs/ssh.log | awk '{
timestamp=""
action=""
user=""
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i == "password"){
action=$(i-1)}
if($i =="for"){
user=$(i+1)}}
if(action!="" && user!="")
print timestamp,action,user
}'
done < analysis/outputs/pwdSpraying.txt 


##Privilege Escalation

grep "sudo" logs/ssh.log

grep "root" logs/ssh.log


##Anomaly detection

grep "Accepted" logs/ssh.log | awk '{
timestamp=""
src=""                     
user=""
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i=="from"){
src=$(i+1)}                
if($i=="for"){
user=$(i+1)}}
if(src!="" && user!="")
print timestamp,src,user
}' 

grep "Accepted" logs/ssh.log | awk '{
timestamp=""             
src=""                 
user=""                                 
timestamp=$1" "$2" "$3
for(i=1;i<=NF;i++){
if($i=="from"){
src=$(i+1)}
if($i=="for"){
user=$(i+1)}}
if(src!="" && user!="")
print timestamp,src,user
}' | awk '{print $5 }' > analysis/outputs/acceptedPwds.txt


while read -r user;do                
echo "[AcceptedPwds] $user"
grep "$user" logs/ssh.log   
done < analysis/outputs/acceptedPwds.txt


----------------------------------------------------------------------------------------------------------------

#Commands used to investigate web.log

##SQLi attacks

grep -Ei "'[[:space:]]*or[[:space:]]*'|--|union[[:space:]]+select" logs/web.log | awk '{print $1}' 
| sort | uniq > analysis/outputs/sqli_ips.txt


while read -r ip;do
echo "[SQLi] $ip"                
grep "$ip" logs/web.log
done < analysis/outputs/sqli_ips.txt

##XSS attacks

grep -Ei "<script|javascript:|onerror=|onload=" logs/web.log | awk '{print $1}' 
| sort | uniq > analysis/outputs/xss_ips.txt

while read -r ip;do                                                                              
echo "[XSS] $ip"
grep "$ip" logs/web.log
done < analysis/outputs/xss_ips.txt 


##Directory traversal

grep -Ei "\.\./|%2e%2e" logs/web.log | awk '{print $1}' | sort | uniq > analysis/outputs/traversal_ips.txt

while read -r ip;do                                                                                       
echo "[DirTraversal] $ip"
grep "$ip" logs/web.log
done < analysis/outputs/traversal_ips.txt


##File enumeration

awk '{print $1, $7}' logs/web.log | sort | uniq | awk '{print $1}' | sort | uniq -c | sort -nr 
| awk '{print $2}' | head -3 > analysis/outputs/fileEnumeration.txt


while read -r ip;do                                                                           
echo "[FileEnumeration] $ip"
grep "$ip" logs/web.log
done < analysis/outputs/fileEnumeration.txt
