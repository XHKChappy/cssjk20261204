interface D1Result<T=unknown>{results:T[];success:boolean;meta:{changes:number;duration:number;last_row_id:number;rows_read:number;rows_written:number};}
interface D1PreparedStatement{bind(...values:any[]):D1PreparedStatement;first<T=Record<string,unknown>>(colName?:string):Promise<T|null>;all<T=Record<string,unknown>>():Promise<D1Result<T>>;run<T=unknown>():Promise<D1Result<T>>;}
interface D1Database{prepare(query:string):D1PreparedStatement;batch<T=unknown>(statements:D1PreparedStatement[]):Promise<D1Result<T>[]>;exec(query:string):Promise<{count:number;duration:number}>;}
interface Fetcher{fetch(input:Request|string,init?:RequestInit):Promise<Response>}
interface ExecutionContext{waitUntil(promise:Promise<any>):void;passThroughOnException():void}
interface ScheduledController{scheduledTime:number;cron:string;noRetry():void}
declare module 'fflate'{export function zipSync(data:Record<string,Uint8Array>,opts?:any):Uint8Array;export function unzipSync(data:Uint8Array,opts?:any):Record<string,Uint8Array>;export function strToU8(s:string):Uint8Array;export function strFromU8(data:Uint8Array):string;}
