// Declared clearnet research: find BEP-20 balanceOf mapping slot index.
import { keccak256, encodeAbiParameters, encodeFunctionData, parseAbi, decodeFunctionResult } from 'viem';
const BLAST='https://bsc-mainnet.public.blastapi.io';
const DATA='https://bsc-dataseed.bnbchain.org';
async function rpc(url,method,params){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(60000)});const j=await r.json();if(j.error)throw new Error(JSON.stringify(j.error));return j.result;}
const ERC20=parseAbi(['function balanceOf(address) view returns (uint256)']);
const tokens={USDT:'0x55d398326f99059fF775485246999027B3197955',WBNB:'0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c'};
const holder='0x000000000000000000000000000000000000dEaD';
const head=await rpc(DATA,'eth_getBlockByNumber',['finalized',false]);
console.log('height',head.number,head.hash,head.stateRoot);
for(const [name,token] of Object.entries(tokens)){
  const data=encodeFunctionData({abi:ERC20,functionName:'balanceOf',args:[holder]});
  const bal=decodeFunctionResult({abi:ERC20,functionName:'balanceOf',data:await rpc(DATA,'eth_call',[{to:token,data},head.number])});
  console.log(name,'balanceOf(burn)=',bal.toString());
  const slots=[];for(let i=0;i<16;i++)slots.push(keccak256(encodeAbiParameters([{type:'address'},{type:'uint256'}],[holder,BigInt(i)])));
  let proof; for(let a=0;a<4&&!proof;a++){try{proof=await rpc(BLAST,'eth_getProof',[token,slots,head.number]);}catch(e){console.log(name,'proof attempt',a,'failed',String(e.message).slice(0,80));await new Promise(r=>setTimeout(r,2000));}}
  if(!proof){console.log(name,'PROOF UNAVAILABLE after retries');continue;}
  proof.storageProof.forEach((sp,i)=>{const v=BigInt(sp.value);if(v!==0n)console.log(name,'slotIndex',i,'value',v.toString(),'match',v===bal);});
  console.log(name,'accountProof nodes',proof.accountProof.length,'storageRoot',proof.storageHash);
}
