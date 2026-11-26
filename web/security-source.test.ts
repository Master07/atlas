import {test,expect} from 'vitest';
import {readFileSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
function files(dir:string):string[]{return readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.isDirectory()?files(join(dir,e.name)):[join(dir,e.name)])}
test('source contains no markup injection or persistent credential APIs',()=>{
 for(const file of files('src')){
  const source=readFileSync(file,'utf8');
  for(const banned of ['dangerouslySetInnerHTML','innerHTML','outerHTML','insertAdjacentHTML','document.write','eval(', 'new Function','localStorage.setItem','sessionStorage.setItem'])expect(source,file).not.toContain(banned);
 }
});
