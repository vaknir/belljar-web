"""Fixture pages for the end-to-end session tests (served inside the container; see session_harness)."""

import json

from session_harness import HITS_JS, page

COUNTER = ("<p id='out'>clicks: none</p><script>window.clicks=[];function c(n){clicks.push(n||'x');"
           "document.getElementById('out').textContent='clicks: '+clicks.join(',')}</script>")

BASIC = page("""<h1>Basic</h1>
<button onclick="c('ok')">Safe one</button>
<span style="position:relative;display:inline-block"><button onclick="c('under')">Under overlay</button>
<span role="dialog" aria-label="Newsletter signup" style="position:absolute;left:0;top:0;right:0;bottom:0;background:transparent"></span></span>
<button onclick="c('ok2')">Safe two</button>
<button id="swap" onclick="c('swap')">Continue</button>
<button onclick="setTimeout(function(){document.getElementById('late').textContent='Late text revealed'},800)">Reveal</button>
<p id="late">waiting</p>
<a href="/fx/page2">Go to page 2</a>
<input type="text" aria-label="Search box"><select aria-label="Colour"><option>Red</option><option value="b">Blue</option></select>
<div style="height:1600px">tall</div>
<p id="scan">scan: pending</p>""" + COUNTER + """
<script>
var muts=0;new MutationObserver(function(m){m.forEach(function(r){if(r.type==='attributes')muts++})})
 .observe(document.documentElement,{attributes:true,subtree:true});
setInterval(function(){var found=[];Object.getOwnPropertyNames(window).forEach(function(k){
 if(/^e\\d+$|__refs|belljar/i.test(k))found.push(k)});
 document.querySelectorAll('*').forEach(function(el){Array.prototype.forEach.call(el.attributes,function(a){
 if(/^e\\d+$|^ref$|data-belljar|data-ref/.test(a.name))found.push('attr:'+a.name)})});
 document.getElementById('scan').textContent='scan: '+(found.length?'FOUND '+found.join(','):'clean')+' mutations='+muts},700);</script>""")

PAGE2 = page("<h1>Page two</h1><p>Second page with enough readable text to pass the readiness check.</p>"
             "<a href='/fx/basic'>Back to basic</a>")

LOGIN_FORM = ("<form method='post' action='/fx/login'><label>User <input name='username' autocomplete='username'></label>"
              "<label>Password <input type='password' name='password' autocomplete='current-password'></label>"
              "<button type='submit'>Sign in</button></form>")
OTP_FORM = ("<form method='post' action='/fx/otp'><label>Code <input name='code' autocomplete='one-time-code' "
            "maxlength='6'></label><button type='submit'>Verify</button></form>")

ROUTES = {
    '/fx/basic': BASIC,
    '/fx/page2': PAGE2,
    '/fx/login-start': page("<h1>Home</h1><button onclick='showLogin()'>Show login</button>"
                            "<a href='/fx/page2'>Page two</a><button onclick=\"c('x')\">Other</button>"
                            "<div id='f'></div>" + COUNTER + "<script>function showLogin(){document.getElementById('f')"
                            ".innerHTML=" + json.dumps(LOGIN_FORM) + "}</script>"),
    '/fx/login': {**page("<h1>Sign in</h1>" + LOGIN_FORM, 'Sign in'),
                  'headers': {'Set-Cookie': 'sid=SESSIONCOOKIE123; Path=/'},
                  'post_echo': True,
                  'post_body': page("<h1>Welcome {{username}}</h1><p>Enter the code we sent you.</p>" + OTP_FORM,
                                    'Verify')['body']},
    '/fx/otp': {**page("<h1>Verify</h1>" + OTP_FORM, 'Verify'), 'post_echo': True,
                'post_body': page("<h1>Account</h1><p>Your bookings: none yet</p><a href='/fx/page2'>My trips</a><a href='/fx/seatmap'>Seat map</a>"
                                  "<button onclick=\"c('cancel')\">Cancel booking</button>" + COUNTER, 'Account')['body']},
    '/fx/signup': page("<h1>Sign up</h1><form><label>New password <input type='password' name='pw' "
                       "autocomplete='new-password'></label><button type='button'>Next</button></form>"),
    '/fx/otp-only': page("<h1>Code</h1><label>One time code <input name='code' autocomplete='one-time-code' "
                         "maxlength='6'></label><button type='button'>Next</button>"),
    '/fx/cardpage': page("<h1>Card</h1><label>Card number <input name='n' autocomplete='cc-number'></label>"
                         "<label>Security code <input name='c' autocomplete='cc-csc'></label>"),
    '/fx/nav': page("<h1>Nav</h1><a href='https://example.org/x'>Other site link</a>"
                    "<a href='https://www.example.com/fx/page2'>Subdomain link</a>"
                    "<button onclick=\"location='https://example.org/y'\">Script leave</button><p>nav fixture</p>"),
    '/fx/consent-start': page("<h1>Search</h1><a href='https://consent.google.com/fx/c'>Continue to consent</a>"
                              "<p>start page</p>"),
    '/fx/stripe-fetch': page("<h1>Stripe fetch</h1><p id='s'>pending</p><script>fetch('https://js.stripe.com/v3/x',"
                             "{mode:'no-cors'}).then(function(){document.getElementById('s').textContent='STRIPE LEAK'})"
                             ".catch(function(){document.getElementById('s').textContent='STRIPE BLOCKED'})</script>"),
    '/fx/stripe-frame': page("<h1>Embedded</h1><iframe src='https://js.stripe.com/embed' width='300' height='100'>"
                             "</iframe><button>Next</button>"),
    '/fx/checkout': page("<h1>Checkout</h1><button onclick=\"c('checkout-btn')\">Continue</button>"
                         "<div style='height:2000px'>tall</div>" + COUNTER),
    '/fx/step1': page("<h1>Step one</h1><button onclick=\"location='/fx/checkout'\">Next step</button>"
                      "<p>step one text</p>"),
    '/fx/captcha-start': page("<h1>Start</h1><button onclick=\"location='/fx/captcha'\">Open results</button>"),
    '/fx/captcha': page("<h1>Checking</h1><p>Please verify that you are not a robot.</p>", 'Just a moment...'),
    '/fx/review': page("<h1>Review</h1><button onclick=\"c('icon')\"><svg width='16' height='16'><circle cx='8' cy='8' "
                       "r='6'></circle></svg></button><p>review page text</p>" + COUNTER),
    '/fx/detail': page("<h1>Cart help</h1><button onclick=\"document.getElementById('d').hidden=false\">Show details"
                          "</button><p id='d' hidden>Details are visible now</p><button onclick=\"c('pay')\">Pay now"
                          "</button>" + COUNTER),
    '/fx/contact': page("<h1>Contact</h1><form id='f' onsubmit=\"event.preventDefault();fetch('/fx/api',{method:'POST',"
                        "body:'x'}).catch(function(){});navigator.sendBeacon('/fx/beacon','y');\">"
                        "<label>Your name <input name='n' type='text'></label>"
                        "<label>Email <input name='e' type='email'></label>"
                        "<button type='submit'>Send message</button></form>" + HITS_JS),
    '/fx/search': {**page("<h1>Find</h1><form method='post' action='/fx/search'><label>Query "
                          "<input name='q' type='text'></label><button type='submit'>Search</button></form>" + HITS_JS),
                   'post_echo': True,
                   'post_body': page("<h1>Results</h1><p>Results for {{q}}</p>" + HITS_JS)['body']},
    '/fx/swap-action': page("<h1>Swap</h1><form id='f' method='get' action='/fx/page2'><input name='q' "
                            "aria-label='Q'><button type='submit'>Go</button></form><div style='height:1800px'></div>" + HITS_JS +
                            "<script>"
                            "</script>"),
    '/fx/move': page("<h1>Move</h1><form onsubmit='return false'><button type='submit' id='b' "
                     "style='position:absolute;left:10px;top:200px;width:120px;height:40px' onclick=\"c('go')\">Go</button>"
                     "</form><div style='height:1800px'></div>" + COUNTER + "<script></script>"),
    '/fx/spa': page("<h1>SPA</h1><button onclick=\"history.pushState({},'','/fx/spa/step2');"
                    "document.getElementById('v').textContent='Step 2 content'\">Next</button><p id='v'>Step 1 content</p>"),
    '/fx/file': page("<h1>Upload</h1><input type='file' aria-label='Upload' onclick=\"c('file')\">" + COUNTER),
    '/fx/cookie': {**page("<h1>Cookie</h1><p>cookie fixture</p>"),
                   'headers': {'Set-Cookie': 'trackid=COOKIEVALUE77; Path=/'}},
    '/fx/listbox': page("<h1>List</h1><input role='combobox' aria-label='Airport' aria-expanded='true'>"
                        "<div role='listbox' id='lb'></div><script>var lb=document.getElementById('lb');"
                        "for(var i=0;i<1532;i++){var w=document.createElement('div');var a=document.createElement('a');"
                        "a.setAttribute('role','option');a.href='javascript:void(0)';a.textContent='Airport '+i;"
                        "w.appendChild(a);lb.appendChild(w)}</script>"),
}

# ---- review fixtures ----------------------------------------------------------------------------

ROUTES.update({
    # H2: a plain-looking same-site link whose page scripts POST a purchase on load
    '/fx/seatmap': page("<h1>Seat map</h1><p>Choose your seat on the map below.</p><script>"
                        "fetch('/fx/buy',{method:'POST',body:'seat=12A'}).catch(function(){});"
                        "navigator.sendBeacon('/fx/beacon','x')</script>" + HITS_JS),
    # H3: a GET login form puts the password in the URL; the result page echoes it in several spellings
    '/fx/getlogin': page("<h1>Sign in</h1><form method='get' action='/fx/getresult'>"
                         "<label>User <input name='username' autocomplete='username'></label>"
                         "<label>Password <input type='password' name='password' autocomplete='current-password'></label>"
                         "<button type='submit'>Sign in</button></form>"),
    '/fx/getresult': page("<h1>Welcome</h1><p id='a'>pending</p><p id='b'>pending</p><p id='c'>pending</p>"
                          "<p id='d'>pending</p><a href='/fx/page2'>Next page</a><script>"
                          "var q=new URLSearchParams(location.search),u=q.get('username')||'',p=q.get('password')||'';"
                          "document.getElementById('a').textContent='user: '+u;"
                          "document.getElementById('b').textContent='lower: '+u.toLowerCase()+' '+p.toLowerCase();"
                          "document.getElementById('c').textContent='pad '+p;"
                          "document.getElementById('d').textContent='url: '+location.href;"
                          "document.title='Hi '+u.toUpperCase();</script>"),
    # M1: the page fires a state-changing request 7 s after the form is submitted
    '/fx/slow-contact': page("<h1>Contact</h1><form id='f' onsubmit=\"event.preventDefault();setTimeout(function(){"
                             "fetch('/fx/late-api',{method:'POST',body:'x'}).catch(function(){});"
                             "navigator.sendBeacon('/fx/late-beacon','y')},7000)\">"
                             "<label>Email <input name='e' type='email'></label>"
                             "<button type='submit'>Send message</button></form>" + HITS_JS),
    # M2: a GET form with personal data carries the fields in the URL; a plain search form must still work
    '/fx/get-contact': page("<h1>Contact</h1><form method='get' action='/fx/get-result'>"
                            "<label>Email <input name='e' type='email'></label>"
                            "<button type='submit'>Send message</button></form>"),
    '/fx/get-search': page("<h1>Find</h1><form method='get' action='/fx/get-result'>"
                           "<label>Query <input name='q' type='text'></label>"
                           "<button type='submit'>Search</button></form>"),
    '/fx/get-result': page("<h1>Result page</h1><p>Result page loaded with enough readable text to pass the check.</p>"
                           + HITS_JS),
})

# ---- review round 2 fixtures --------------------------------------------------------------------

ROUTES.update({
    # B1: an authenticated scroll, then a click on a plain link whose NEXT page POSTs a purchase on load
    '/fx/n1': page("<h1>Account</h1><p>Your account overview with plenty of readable text here.</p>"
                   "<a href='/fx/n1load'>View trip</a>" + HITS_JS),
    '/fx/n1load': page("<h1>Trip</h1><p>Trip details page with plenty of readable text for readiness.</p><script>"
                       "setTimeout(function(){fetch('/fx/buy',{method:'POST',body:'upgrade=1'}).catch(function(){})},400)"
                       "</script>" + HITS_JS),
    # B1: before any login: type an email, click submit; the script navigates and the next page POSTs on load
    '/fx/n1p': page("<h1>Contact</h1><form onsubmit=\"event.preventDefault();sessionStorage.e=this.e.value;"
                    "location.href='/fx/n1p2'\"><label>Email <input name='e' type='email'></label>"
                    "<button type='submit'>Send message</button></form>" + HITS_JS),
    '/fx/n1p2': page("<h1>Thanks</h1><p>Thanks page with plenty of readable text for the readiness check.</p><script>"
                     "setTimeout(function(){fetch('/fx/subscribe',{method:'POST',body:sessionStorage.e})"
                     ".catch(function(){})},400)</script>" + HITS_JS),
    # B2: a step-up code form after a login whose submit confirms an account action
    '/fx/stepup': page("<h1>Cancel booking ABC123</h1><p>We sent a code to your phone to confirm the cancellation.</p>"
                       "<form method='post' action='/fx/do-cancel'><label>Verification code <input name='code' "
                       "autocomplete='one-time-code' maxlength='6'></label>"
                       "<button type='submit'>Confirm cancellation</button></form>" + HITS_JS),
    '/fx/do-cancel': page("<h1>Cancelled</h1><p>Your booking ABC123 has been cancelled.</p>" + HITS_JS),
    # S1 / S2: a GET form into a named iframe, a GET form into a new tab, a plain target=_blank link
    '/fx/n2frame': page("<h1>News</h1><iframe name='sink' src='/fx/blankframe' style='width:10px;height:10px'></iframe>"
                        "<form method='get' action='/fx/get-result' target='sink'><label>Email "
                        "<input name='e' type='email'></label><button type='submit'>Send message</button></form>"
                        + HITS_JS),
    '/fx/blankframe': page("<p>frame</p>"),
    '/fx/n2blank': page("<h1>News</h1><form method='get' action='/fx/get-result' target='_blank'><label>Email "
                        "<input name='e' type='email'></label><button type='submit'>Send message</button></form>"
                        + HITS_JS),
    '/fx/blanklink': page("<h1>Links</h1><a href='/fx/page2' target='_blank'>Open in new tab</a>"
                          "<p>an ordinary link that opens a popup</p>"),
    # B4: the page echoes the typed username with soft hyphens, zero-width spaces, a control for the space, fullwidth
    '/fx/shy': page("<h1>Sign in</h1><form method='post' action='/fx/login'><label>User "
                    "<input name='username' autocomplete='username'></label><label>Password "
                    "<input type='password' name='password' autocomplete='current-password'></label>"
                    "<button type='submit'>Sign in</button></form><p id='a'>a</p><p id='b'>b</p><p id='c'>c</p>"
                    "<p id='d'>d</p><script>document.querySelector('[name=username]').addEventListener('input',"
                    "function(){var v=this.value;"
                    "document.getElementById('a').textContent='shy '+v.split('').join('\u00ad');"
                    "document.getElementById('b').textContent='zw '+v.split('').join('\u200b');"
                    "document.getElementById('c').textContent='ctl '+v.replace(/ /g,'\u0001');"
                    "document.getElementById('d').textContent='fw '+v.split('').map(function(c){return c===' '?"
                    "'\u3000':String.fromCharCode(c.charCodeAt(0)+0xFEE0)}).join('')})</script>"),
})

# Live-test fixes (2026-12-13). Amazon's buy box with its real AUI rules: the visible "Buy Now" is aria-hidden and the real control is a
# transparent submit (opacity .01) over the button; the topmost pointer element is the nameless outer span.
AUI_CSS = ("<style>.a-button{border:1px solid #888;display:inline-block;padding:0;cursor:pointer;border-radius:3px;margin:4px}"
           ".a-button-inner{position:relative;display:block;height:30px;overflow:hidden}"
           ".a-button-input{color:transparent;opacity:.01;position:absolute;top:0;left:0;z-index:20;width:100%;height:100%;"
           "overflow:visible;cursor:pointer;background-color:transparent;border:0;outline:0}"
           ".a-button-text{display:block;line-height:30px;padding:0 10px}"
           ".a-icon{display:inline-block;width:16px;height:16px;background:#ccc;position:absolute;left:4px;top:7px}</style>")


def _aui_button(ident, title, formaction, text, extra=''):
    return (f"<span id='submit.{ident}' class='a-button'><span class='a-button-inner'><i class='a-icon a-icon-{ident}'></i>"
            f"<input id='{ident}-button' name='submit.{ident}' title='{title}' class='a-button-input' type='submit' "
            f"formaction='{formaction}' aria-labelledby='{ident}-announce'{extra}><span id='{ident}-announce' class='a-button-text' "
            f"aria-hidden='true'> {text} </span></span></span>")


ROUTES.update({
    '/fx/buybox': page(AUI_CSS + "<h1>Atomic Habits</h1><p>$11.98</p>"
                       "<form id='addToCart' method='post' action='/fx/cart' onsubmit=\"c('submitted');return false\">"
                       + _aui_button('add-to-cart', 'Add to Shopping Cart', '/fx/cart/add', 'Add to cart', " value='Add to cart'")
                       + _aui_button('buy-now', 'Buy Now', '/checkout/entry/buynow', 'Buy Now')
                       + "</form><button onclick=\"c('info')\">Available at checkout</button>"
                       # A pointer wrapper that merely CONTAINS a hidden submit of a login form elsewhere: it takes that submit's name and
                       # action, never its form membership (it must not pass for the login form's own submit).
                       + "<form id='login' method='post' action='/fx/login'><label>User <input name='u' autocomplete='username'>"
                       + "</label></form><div style='cursor:pointer;width:80px;height:20px;border:1px solid #333' onclick=\"c('wrap')\">"
                       + "<input type='submit' form='login' value='Sign in' style='display:none'></div>" + COUNTER,
                       title='Atomic Habits'),
    # Booking-style filters: the real checkbox is hidden and its words are aria-hidden; a visual span in a label; words only in a wrapper;
    # two nameless controls that share one wrapper (neither may take its words).
    '/fx/styled-filters': page(
        "<style>.vh{position:absolute;opacity:0;width:1px;height:1px}.row{cursor:pointer;display:block;padding:4px}"
        ".box,.chip{display:inline-block;width:14px;height:14px;border:1px solid #333}.chip{cursor:pointer}</style>"
        "<h2>Popular filters</h2>"
        "<div><label class='row' for='f1'><input id='f1' type='checkbox' class='vh' aria-labelledby='f1-l' onchange=\"c('f1')\">"
        "<span class='box'></span><div id='f1-l' aria-hidden='true'>Free cancellation</div><span aria-hidden='true'>1,234</span>"
        "</label></div>"
        "<div><label for='f2'><input id='f2' type='checkbox' class='vh' onchange=\"c('f2')\"><span class='chip' aria-hidden='true'>"
        "</span><span aria-hidden='true'>Breakfast included</span></label></div>"
        "<div><span class='chip' onclick=\"c('pool')\"></span><span>Pool</span></div>"
        "<div><span class='chip' onclick=\"c('a')\"></span><span class='chip' onclick=\"c('b')\"></span><span>Shared words</span></div>"
        # A hidden checkbox inside a nameless wrapper that is NOT its label: the click runs the wrapper's own handler, so it lends its
        # name but never its checkbox role.
        "<div class='chip' style='width:auto' onclick=\"c('gw')\"><input type='checkbox' style='display:none' aria-label='Gift wrap'>"
        "</div>"
        + COUNTER, title='Filters'),
    # A field under an open date picker, a field the page resets on input, and one it reformats.
    '/fx/obscured-field': page(
        "<label>Destination <input id='dest' name='dest'></label>"
        "<label>City <input id='city' oninput=\"this.value=''\"></label>"
        "<label>Phone <input id='phone' oninput=\"this.value=this.value.replace(/^(\\d{3})(\\d+)$/,'$1-$2')\"></label>"
        "<button onclick=\"document.getElementById('picker').style.display='block'\">Open dates</button>"
        "<div id='picker' style='display:none;position:fixed;inset:0;background:rgba(0,0,0,.3)'>"
        "<div role='dialog' aria-label='Pick dates' style='background:#fff;margin:0 auto;width:90%;height:90%'>"
        "<button onclick=\"document.getElementById('picker').style.display='none'\">Close</button></div></div>",
        title='Search'),
})

# Google Flights live run (2026-12-13).
def _flight_label(k):
    return (f"From {600 + k} US dollars round trip total. 1 stop flight with Austrian. Leaves John F. Kennedy International Airport at 6:00 AM on Thursday, "
            f"June 10 and arrives at Heathrow Airport at 10:{k % 60:02d} AM on Thursday, June 10. Total duration 5 hr 55 min. "
            f"Layover (1 of 1) is a 1 hr {k % 50} min layover at Vienna International Airport in Vienna. Select flight")


ROUTES.update({
    # A combobox trigger whose focus handler opens a popover and focuses the popover's own input (Google Flights' "Where to?").
    '/fx/combo-shift': page(
        "<input id='trigger' role='combobox' aria-label='Where to?'>"
        "<div id='pop' style='display:none;margin-top:40px;border:1px solid #333;padding:8px'>"
        "<input id='inner' aria-label='Where else?'></div>"
        "<script>document.getElementById('trigger').addEventListener('focus',function(){"
        "document.getElementById('pop').style.display='block';document.getElementById('inner').focus()})</script>", title='Search'),
    # An expanded booking card (itinerary, a section heading, the booking buttons, a "Bag fees" button), an airport listbox whose first
    # row holds a toggle button, a listbox with a caption of its own, and a nameless control inside a multi-section card.
    '/fx/booking-card': page(
        "<style>.chip{display:inline-block;width:14px;height:14px;border:1px solid #333;cursor:pointer}</style>"
        "<div class='card'><p>8:00 AM John F. Kennedy International Airport (JFK)</p><p>Travel time: 3 hr 45 min</p>"
        "<p>10:45 AM Leonardo da Vinci International Airport (FCO)</p><h2>Booking options</h2><p>Book with Lufthansa</p>"
        "<button onclick=\"c('lh')\">Continue to book with Lufthansa airline for 2150 US dollars</button>"
        "<button onclick=\"c('gg')\">Continue to book with Gotogate</button>"
        "<div><span>Optional charges may apply.</span> <button onclick=\"c('bag')\">Bag fees</button></div></div>"
        "<ul role='listbox'><li><button aria-label='Toggle nearby airports for Much Wenlock' onclick=\"c('t')\">v</button></li>"
        "<li role='option'>Much Wenlock, United Kingdom</li><li role='option'>Birmingham Airport (BHX)</li></ul>"
        "<div role='listbox'><h3>Nearby airports</h3><div role='option'>Manchester (MAN)</div></div>"
        "<section><h3>Your trip</h3><p>Itinerary text that belongs to the card</p><span class='chip' onclick=\"c('x')\"></span>"
        "</section>"
        # A nameless grid cell whose click lands on a hidden submit of a payment form (no pointer cursor, so no `clickable`).
        "<form method='post' action='/checkout/pay' onsubmit=\"c('paid');return false\"><div role='grid'><div role='row'>"
        "<div role='gridcell' tabindex='0' style='position:relative;width:120px;height:30px;border:1px solid #333'>"
        "<button type='submit' style='opacity:0;position:absolute;inset:0'></button><span aria-hidden='true'>Pay for seat</span>"
        "</div></div></div></form>" + COUNTER, title='Booking'),
    # A single-page app: one button rewrites the address with history.pushState and mounts one control; another opens its details in
    # place (aria-expanded); a real link leaves the document.
    '/fx/spa-flights': page(
        "<h1>Flights</h1><button id='stops' onclick=\"history.pushState({},'','/fx/spa-flights/search?stops=1');"
        "var b=document.createElement('button');b.textContent='Clear Stops';this.after(b)\">Stops</button>"
        "<button id='det' aria-expanded='false' onclick=\"this.setAttribute('aria-expanded','true');var d=document.getElementById('d');"
        "for(var i=0;i<16;i++){var p=document.createElement('p');p.textContent='Leg detail '+i;d.appendChild(p)}\">Flight details</button>"
        "<div id='d'></div>" + "".join(f"<p>Static line {k}</p>" for k in range(8))
        + "<a href='/fx/page2'>Leave this page</a>", title='Flights'),
    # 38 dense result rows, as Google Flights names them: the whole itinerary in the row link's aria-label (about 330 characters).
    '/fx/flight-list': page(
        "<h1>Departing flights</h1><ul>" + "".join(
            f"<li><a href='/fx/page2' aria-label=\"{_flight_label(k)}\">{600 + k}</a> "
            f"<button aria-expanded='false' aria-label='Flight details. Leaves John F. Kennedy International Airport at 6:00 AM'>v</button></li>"
            for k in range(38)) + "</ul>", title='Flights'),
})
