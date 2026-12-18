/*
 * PassGuard passphrase word pool
 * ------------------------------
 * 512 common, easy-to-visualize English words (3-9 letters, lowercase).
 * The generator selects words uniformly at random with crypto.getRandomValues.
 * 512 words = 9 bits per word inside this pool. The analyzer uses the same
 * 9-bit figure so passphrase strength is never overstated. Diceware itself
 * uses 7,776 words (12.9 bits); this pool is a smaller, curated vocabulary.
 *
 * This list contains no passwords, usernames, or secrets. It is a generic
 * vocabulary for building memorable passphrases locally.
 */
window.PG_WORDS = Object.freeze([
  // 01 - Nature & landscapes
  'acorn', 'agate', 'alpine', 'aspen', 'basin', 'bayou', 'beach', 'birch',
  'bloom', 'bluff', 'boulder', 'branch', 'breeze', 'brook', 'cactus', 'canyon',
  'cedar', 'cliff', 'clover', 'coral', 'cove', 'creek', 'crested', 'crystal',
  'cypress', 'delta', 'desert', 'dune', 'ember', 'fern', 'field', 'fjord',
  // 02 - Animals
  'badger', 'beaver', 'beetle', 'bison', 'bobcat', 'buffalo', 'camel', 'canary',
  'cheetah', 'cobra', 'condor', 'cougar', 'coyote', 'crane', 'cricket', 'dolphin',
  'donkey', 'eagle', 'falcon', 'ferret', 'finch', 'flamingo', 'fox', 'gazelle',
  'gecko', 'giraffe', 'gopher', 'heron', 'hippo', 'hornet', 'iguana', 'jaguar',
  // 03 - Food & drink
  'almond', 'apricot', 'bacon', 'bagel', 'banana', 'barley', 'basil', 'berry',
  'biscuit', 'butter', 'cabbage', 'carrot', 'cashew', 'celery', 'cereal', 'cherry',
  'chili', 'cinnamon', 'coconut', 'cookie', 'corn', 'cream', 'cumin', 'donut',
  'garlic', 'ginger', 'grape', 'nutmeg', 'lemon', 'lentil', 'mango', 'melon',
  // 04 - Household & objects
  'anchor', 'anvil', 'apron', 'arrow', 'atlas', 'badge', 'barrel', 'basket',
  'beacon', 'blanket', 'bottle', 'bucket', 'button', 'candle', 'carpet', 'cart',
  'cauldron', 'goblet', 'clock', 'compass', 'cradle', 'curtain', 'cushion', 'dagger',
  'desk', 'door', 'drawer', 'drum', 'engine', 'flask', 'funnel', 'gadget',
  // 05 - Travel & places
  'airport', 'alley', 'atrium', 'attic', 'bazaar', 'bridge', 'cabin', 'canal',
  'castle', 'cavern', 'chapel', 'citadel', 'cottage', 'crater', 'harbor', 'haven',
  'hostel', 'island', 'jungle', 'lagoon', 'lantern', 'library', 'market', 'meadow',
  'museum', 'oasis', 'orchard', 'palace', 'patio', 'pier', 'plaza', 'quarry',
  // 06 - Weather & space
  'aurora', 'blizzard', 'bolt', 'comet', 'cumulus', 'deluge', 'drizzle', 'dust',
  'eclipse', 'fog', 'frost', 'galaxy', 'gale', 'hail', 'haze', 'horizon',
  'hurricane', 'ice', 'lightning', 'meteor', 'mist', 'moon', 'nebula', 'nova',
  'orbit', 'planet', 'quasar', 'rainbow', 'rain', 'snow', 'star', 'thunder',
  // 07 - Actions & verbs
  'admire', 'ascend', 'balance', 'blossom', 'bounce', 'breathe', 'build', 'capture',
  'carve', 'climb', 'collect', 'connect', 'craft', 'create', 'dance', 'dazzle',
  'deliver', 'discover', 'drift', 'explore', 'gather', 'glide', 'harvest', 'ignite',
  'imagine', 'invent', 'journey', 'launch', 'listen', 'mingle', 'nurture', 'observe',
  // 08 - Adjectives
  'agile', 'ancient', 'brave', 'bright', 'brisk', 'calm', 'cheerful', 'clever',
  'cosmic', 'curious', 'daring', 'eager', 'elegant', 'fierce', 'gentle', 'golden',
  'sublime', 'happy', 'humble', 'jolly', 'keen', 'lively', 'lucid', 'mellow',
  'nimble', 'noble', 'placid', 'playful', 'proud', 'quiet', 'rapid', 'serene',
  // 09 - Colors, shades & materials
  'azure', 'bronze', 'charcoal', 'copper', 'cyan', 'ebony', 'emerald', 'gold',
  'indigo', 'ivory', 'jade', 'jet', 'lavender', 'lilac', 'lime', 'magenta',
  'maroon', 'olive', 'onyx', 'opal', 'pearl', 'plum', 'purple', 'ruby',
  'saffron', 'scarlet', 'granite', 'slate', 'teal', 'topaz', 'umber', 'violet',
  // 10 - Music & arts
  'banjo', 'bassoon', 'canvas', 'cello', 'chalk', 'chorus', 'clay', 'doodle',
  'easel', 'encore', 'etching', 'fiddle', 'flute', 'fresco', 'guitar', 'harp',
  'lyric', 'mandolin', 'melody', 'mosaic', 'mural', 'oboe', 'opera', 'palette',
  'pastel', 'pencil', 'piano', 'poem', 'portrait', 'pottery', 'rhythm', 'sketch',
  // 11 - Science & technology
  'atom', 'battery', 'binary', 'byte', 'cable', 'capsule', 'cipher', 'circuit',
  'codec', 'cosmos', 'data', 'diode', 'electron', 'fiber', 'filter', 'fusion',
  'gravity', 'laser', 'lens', 'lever', 'magnet', 'modem', 'neutron', 'photon',
  'pixel', 'plasma', 'proton', 'pulse', 'radar', 'relay', 'robot', 'sensor',
  // 12 - Sports & play
  'archery', 'billiards', 'bat', 'bicycle', 'bowling', 'boxing', 'canoe', 'chess',
  'climbing', 'croquet', 'curling', 'cycling', 'darts', 'diving', 'fencing', 'fishing',
  'frisbee', 'golf', 'handball', 'hopscotch', 'hurdle', 'javelin', 'kayak', 'marathon',
  'net', 'paddle', 'polo', 'puck', 'racing', 'racket', 'rowing', 'rugby',
  // 13 - Occupations & people
  'archer', 'artist', 'baker', 'barber', 'bard', 'captain', 'chandler', 'chef',
  'cobbler', 'courier', 'dancer', 'doctor', 'drummer', 'farmer', 'fiddler', 'gardener',
  'guard', 'harper', 'healer', 'herald', 'herder', 'jeweler', 'jockey', 'judge',
  'keeper', 'knight', 'mason', 'merchant', 'miner', 'monk', 'nurse', 'painter',
  // 14 - Clothing, body & accessories
  'ankle', 'armor', 'beads', 'belt', 'beret', 'blazer', 'bonnet', 'boot',
  'bracelet', 'brooch', 'buckle', 'cape', 'cloak', 'collar', 'cuff', 'earring',
  'elbow', 'fabric', 'feather', 'finger', 'fleece', 'glove', 'goggles', 'hood',
  'jacket', 'jersey', 'lapel', 'locket', 'mitten', 'necklace', 'pocket', 'scarf',
  // 15 - Abstract qualities
  'ardor', 'bliss', 'candor', 'charm', 'clarity', 'comfort', 'courage', 'delight',
  'destiny', 'dream', 'echo', 'essence', 'faith', 'favor', 'fortune', 'glee',
  'glory', 'harmony', 'hope', 'honor', 'insight', 'joy', 'karma', 'kindness',
  'justice', 'logic', 'luck', 'marvel', 'memory', 'mercy', 'miracle', 'mystery',
  // 16 - Playful & miscellaneous
  'balloon', 'banquet', 'carnival', 'catapult', 'chime', 'cocoon', 'crown', 'daydream',
  'domino', 'damselfly', 'dreamer', 'festival', 'firefly', 'firework', 'flotilla', 'fountain',
  'galleon', 'gargoyle', 'gazebo', 'gizmo', 'gondola', 'iceberg', 'igloo', 'jigsaw',
  'jamboree', 'kite', 'labyrinth', 'lullaby', 'memento', 'mirage', 'origami', 'palisade'
]);
