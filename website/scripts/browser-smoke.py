"""Private loopback browser smoke test and desktop/mobile visual artifacts."""
import argparse
import functools
import http.server
import json
import os
import pathlib
import threading
from playwright.sync_api import sync_playwright, expect

path=pathlib.Path(__file__).resolve().parents[1]
dist=path/'dist'
parser=argparse.ArgumentParser()
parser.add_argument('--output',type=pathlib.Path,required=True)
args=parser.parse_args()
args.output.mkdir(parents=True,exist_ok=True)
class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*_args):
        pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),functools.partial(QuietHandler,directory=str(dist)))
threading.Thread(target=server.serve_forever,daemon=True).start()
base=f'http://127.0.0.1:{server.server_port}'
data=json.loads((dist/'api/catalog.json').read_text())
explorer=json.loads((dist/'api/explorer.json').read_text())
historical=json.loads((dist/'api/historical-skusipolicy.json').read_text())
only=[r for r in explorer if r['kind']=='historical']
errors=[]
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('BOOTLOADERS_CHROMIUM') or None,headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'])
    desktop=browser.new_context(viewport={'width':1440,'height':1120},device_scale_factor=1,permissions=['clipboard-read','clipboard-write'])
    page=desktop.new_page()
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.goto(base+'/',wait_until='networkidle')
    page.get_by_text(f'{len(explorer):,} entries matching',exact=True).wait_for()
    assert page.locator('tbody tr').count()==12
    assert page.locator('[data-prev]').is_disabled()
    page.screenshot(path=str(args.output/'bootloaders-desktop-home.png'),full_page=True)
    page.screenshot(path=str(args.output/'bootloaders-desktop-hero.png'),full_page=False)
    page.locator('[data-next]').click()
    assert page.locator('[data-range]').inner_text().startswith('Showing 13–24')
    page.locator('[data-prev]').click()
    candidate=next(x for x in data if x['fileHashes'])
    query=candidate['fileHashes'][0]
    page.locator('#catalog-query').fill(query)
    matches=[e for e in explorer if query in e['hashes']]
    assert page.locator('[data-count]').inner_text().startswith(f'{len(matches):,} entr')
    assert any(candidate['id'] in (link.get_attribute('href') or '') for link in page.locator('tbody a').all())
    page.locator('#catalog-query').fill('')
    page.locator('#digest-field').select_option('peOnly')
    pe_only=[e for e in explorer if not e['fileHashes'] and not e['fileSha1s'] and not e['fileMd5s'] and e['peHashes']]
    assert page.locator('[data-count]').inner_text().startswith(f'{len(pe_only):,} entr')
    page.screenshot(path=str(args.output/'bootloaders-desktop-filter.png'),full_page=False)
    page.locator('#digest-field').select_option('sha1')
    sha_ones=sum(bool(e['fileSha1s']) for e in explorer)
    assert page.locator('[data-count]').inner_text().startswith(f'{sha_ones:,} entr')
    page.locator('#digest-field').select_option('all')
    arch=data[0]['architecture']
    page.locator('#arch').select_option(arch)
    assert page.locator('[data-count]').inner_text().startswith(f"{sum(e['architecture']==arch for e in explorer):,} entr")
    page.locator('#arch').select_option('all')
    page.locator('[data-class="Historical policy"]').click()
    page.locator('#catalog-sort').select_option('name')
    assert page.locator('tbody .file-link').first.inner_text()==min(r['name'] for r in only)
    page.locator('[data-class="all"]').click()
    page.locator('#catalog-query').fill('unlikely-no-such-bootloader-record')
    assert page.get_by_text('No matching records.').is_visible() or page.locator('tbody').inner_text().startswith('No matching records')
    page.locator('#catalog-query').fill('')
    page.goto(base+'/bootloaders/'+candidate['id']+'/',wait_until='networkidle')
    assert page.get_by_text(candidate['id'],exact=True).is_visible()
    assert page.get_by_text('PE Authenticode SHA-256',exact=True).is_visible()
    page.locator('[data-copy]').first.click()
    expect(page.locator('[data-copy]').first).to_have_text('Copied')
    assert page.evaluate('navigator.clipboard.readText()')==page.locator('[data-copy]').first.get_attribute('data-copy')
    page.screenshot(path=str(args.output/'bootloaders-desktop-detail.png'),full_page=True)
    page.goto(base+'/revocations/',wait_until='networkidle')
    assert page.get_by_text('Microsoft Secure Boot Objects',exact=True).first.is_visible()
    assert page.get_by_text('Security-version revocations',exact=True).is_visible()
    page.screenshot(path=str(args.output/'bootloaders-desktop-revocations.png'),full_page=True)
    page.get_by_role('link',name='View historical evidence in catalog →').click()
    page.get_by_role('heading',name='Search the catalog.').wait_for()
    expect(page.locator('[data-count]')).to_have_text(f'{len(explorer):,} entries matching')
    assert page.locator('#historical-evidence').get_attribute('open') is not None
    page.locator('[data-class="Historical policy"]').click()
    expect(page.locator('[data-count]')).to_have_text(f'{len(only):,} entries matching')
    assert page.locator('tbody a').count()==0
    historical_digest=only[0]['peHashes'][0]
    page.locator('#catalog-query').fill(historical_digest)
    expect(page.locator('[data-count]')).to_have_text('1 entry matching')
    expect(page.locator('tbody')).to_contain_text(historical_digest)
    expect(page.locator('tbody')).to_contain_text('Historical policy')
    expect(page.locator('tbody')).to_contain_text('Not in pinned DBX')
    expect(page.locator('tbody')).to_contain_text('PE only')
    page.screenshot(path=str(args.output/'bootloaders-desktop-historical.png'),full_page=False)
    page.locator('[data-class="all"]').click()
    overlap=next(r for r in historical['records'] if r['catalogIds'])
    page.locator('#catalog-query').fill(overlap['authenticodeSha256'])
    expect(page.locator('[data-count]')).to_have_text(f"{len(overlap['catalogIds'])} "+('entry' if len(overlap['catalogIds'])==1 else 'entries')+' matching')
    assert page.locator('tbody a').count()==len(overlap['catalogIds'])
    expect(page.locator('tbody')).to_contain_text('Also in historical Windows policy')
    page.locator('#catalog-query').fill('0'*64)
    expect(page.locator('[data-count]')).to_have_text('0 entries matching')
    page.goto(base+'/search/?q='+historical_digest,wait_until='networkidle')
    expect(page.locator('[data-count]')).to_have_text('1 entry matching')
    page.goto(base+'/api/',wait_until='networkidle')
    assert page.get_by_text('/api/bootloaders.json',exact=True).is_visible()
    page.goto(base+'/search/',wait_until='networkidle')
    assert page.get_by_text('Search the catalog.',exact=True).is_visible()
    page.locator('[data-theme-toggle]').click()
    assert page.locator('html').get_attribute('data-theme')=='light'
    page.reload(wait_until='networkidle')
    assert page.locator('html').get_attribute('data-theme')=='light'
    page.locator('[data-theme-toggle]').click()
    print("Desktop browser interaction tests passed.",flush=True)
    mobile=browser.new_context(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True)
    phone=mobile.new_page()
    phone.on('pageerror',lambda e:errors.append(str(e)))
    phone.goto(base+'/',wait_until='networkidle')
    assert phone.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), 'Mobile horizontal overflow'
    phone.screenshot(path=str(args.output/'bootloaders-mobile-home.png'),full_page=False)
    phone.screenshot(path=str(args.output/'bootloaders-mobile-full.png'),full_page=True)
    phone.locator('#explorer').scroll_into_view_if_needed()
    phone.screenshot(path=str(args.output/'bootloaders-mobile-catalog.png'),full_page=False)
    phone.locator('#catalog-query').fill(query)
    assert phone.locator('[data-count]').inner_text().startswith(f'{len(matches):,} entr')
    phone.locator('tbody a').first.click()
    phone.wait_for_load_state('networkidle')
    assert phone.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), 'Mobile detail horizontal overflow'
    phone.screenshot(path=str(args.output/'bootloaders-mobile-detail.png'),full_page=True)
    phone.goto(base+'/search/?q='+historical_digest,wait_until='networkidle')
    expect(phone.locator('[data-count]')).to_have_text('1 entry matching')
    assert phone.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), 'Mobile historical page horizontal overflow'
    phone.screenshot(path=str(args.output/'bootloaders-mobile-historical.png'),full_page=True)
    print("Mobile browser interaction tests passed.",flush=True)
    no_js=browser.new_context(java_script_enabled=False,viewport={'width':1280,'height':900})
    static=no_js.new_page()
    static.goto(base+'/bootloaders/')
    assert static.locator('.directory li').count()==len(data)
    print("No-JavaScript static directory checked.",flush=True)
    browser.close()
server.shutdown()
assert not errors,errors
print('Browser smoke test passed: search by digest, architecture and evidence filters, paging, sorting, empty state, detail route, copy, dark/light persistence, mobile no horizontal overflow, static directory, no page errors.')
